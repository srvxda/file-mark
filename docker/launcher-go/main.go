package main

import (
	"bytes"
	"compress/gzip"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

//go:embed index.html.gz
var htmlGz []byte

var coreName string
var showLog bool
var binPath string
var corePlain []byte
var execPath string
var downloaded bool
var execDir string
var childMu sync.Mutex
var child *exec.Cmd
var terminating atomic.Int32
var resolved map[string]string

func logf(f string, a ...interface{}) {
	if showLog {
		fmt.Printf(f+"\n", a...)
	}
}
func truthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on":
		return true
	}
	return false
}
func normBool(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on":
		return "true"
	case "false", "0", "no", "off":
		return "false"
	}
	return v
}

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
var verRe = regexp.MustCompile(`^v[0-9]+\.[0-9]+(\.[0-9]+)?$`)

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return fmt.Sprintf("%x", b)
}
func randName(dir string) string {
	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	for {
		b := make([]byte, 6)
		rand.Read(b)
		name := make([]byte, 6)
		for i := range name {
			name[i] = chars[int(b[i])%36]
		}
		if _, err := os.Stat(filepath.Join(dir, string(name))); err != nil {
			return string(name)
		}
	}
}
func writeAll(f *os.File, data []byte) error {
	for len(data) > 0 {
		n, err := f.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
func writeExclusive(file string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if err := writeAll(f, data); err != nil {
		f.Close()
		os.Remove(file)
		return err
	}
	if err := f.Chmod(perm); err != nil {
		f.Close()
		os.Remove(file)
		return err
	}
	return f.Close()
}
func probeExecDir(dir string) bool {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return false
	}
	var probe string
	for i := 0; i < 20 && probe == ""; i++ {
		cand := filepath.Join(dir, ".exec-probe-"+randHex(4)+".sh")
		if err := writeExclusive(cand, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return false
		}
		probe = cand
	}
	if probe == "" {
		return false
	}
	defer os.Remove(probe)
	cmd := exec.Command(probe)
	done := make(chan error, 1)
	go func() { done <- cmd.Run() }()
	select {
	case err := <-done:
		return err == nil
	case <-time.After(3 * time.Second):
		cmd.Process.Kill()
		return false
	}
}
func cacheName() string {
	v := strings.TrimSpace(cfg("CACHE_DIR"))
	if v == "" {
		v = ".cache"
	}
	n := filepath.Base(v)
	if n == "" || n == "." || n == ".." || n == "/" {
		return ".cache"
	}
	return n
}
func validHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$`).MatchString(host) {
		for _, x := range strings.Split(host, ".") {
			n, _ := strconv.Atoi(x)
			if n > 255 {
				return false
			}
		}
		return true
	}
	if strings.Contains(host, ":") {
		if !regexp.MustCompile(`^[0-9A-Fa-f:]+$`).MatchString(host) {
			return false
		}
		for _, x := range strings.Split(host, ":") {
			if len(x) > 4 {
				return false
			}
		}
		return true
	}
	return regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?)*$`).MatchString(host)
}
func pickExecDir(here string) string {
	name := cacheName()
	cwd, _ := os.Getwd()
	bases := []string{here, cwd, "/var/tmp", os.Getenv("TMPDIR"), os.TempDir(), "/tmp", "/data", os.Getenv("HOME"), "/dev/shm"}
	seen := map[string]bool{}
	for _, b := range bases {
		if b == "" {
			continue
		}
		d := filepath.Join(b, name)
		if seen[d] {
			continue
		}
		seen[d] = true
		if probeExecDir(d) {
			return d
		}
	}
	return ""
}
func parseDotX(text string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		s = strings.TrimSpace(strings.TrimPrefix(s, "export "))
		i := strings.Index(s, "=")
		if i <= 0 {
			continue
		}
		k := strings.TrimSpace(s[:i])
		ok := k != ""
		for j := 0; j < len(k); j++ {
			c := k[j]
			if !(c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || j > 0 && c >= '0' && c <= '9') {
				ok = false
			}
		}
		if !ok {
			continue
		}
		v := strings.TrimSpace(s[i+1:])
		if len(v) >= 2 && (v[0] == '\'' && v[len(v)-1] == '\'' || v[0] == '"' && v[len(v)-1] == '"') {
			v = v[1 : len(v)-1]
		}
		if v != "" {
			m[strings.ToUpper(k)] = v
		}
	}
	return m
}
func readDotX(here string) map[string]string {
	data, err := os.ReadFile(filepath.Join(here, ".x"))
	if err != nil {
		return map[string]string{}
	}
	text := strings.TrimSpace(string(data))
	if text == "" {
		return map[string]string{}
	}
	plainKv := regexp.MustCompile(`(?m)^\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=`).MatchString(text)
	if !plainKv {
		compact := strings.Join(strings.Fields(text), "")
		if regexp.MustCompile(`^[A-Za-z0-9+/_-]+={0,2}$`).MatchString(compact) {
			b64 := strings.NewReplacer("-", "+", "_", "/").Replace(compact)
			for len(b64)%4 != 0 {
				b64 += "="
			}
			if plain, err := base64.StdEncoding.DecodeString(b64); err == nil &&
				!strings.ContainsRune(string(plain), '\uFFFD') && strings.Contains(string(plain), "=") {
				return parseDotX(string(plain))
			}
		}
	}
	return parseDotX(text)
}
func cfg(k string) string {
	return resolved[k]
}
func appPath() string {
	k := strings.TrimSpace(cfg("APP_PATH"))
	if len(k) < 12 {
		fmt.Fprintln(os.Stderr, "ERROR: APP_PATH config error")
		os.Exit(2)
	}
	return k
}

var datMap = map[string]string{"servws": "core/wsco.dat", "servsb": "core/sbco.dat", "servxy": "core/xyco.dat"}

func httpGet(u string, timeout time.Duration, limit int64) ([]byte, error) {
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "launcher")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, limit+1))
}
var coreVersion string

func coreBases() []string {
	cdn := "https://cdn.jsdelivr.net/gh/srvxda/file-mark@"
	raw := "https://raw.githubusercontent.com/srvxda/file-mark/"
	if b, err := httpGet(raw+"main/core/version.txt", 8*time.Second, 1024); err == nil {
		ver := strings.TrimSpace(string(b))
		if verRe.MatchString(ver) {
			coreVersion = ver
			return []string{cdn + ver + "/", raw + ver + "/"}
		}
	}
	coreVersion = ""
	fmt.Fprintln(os.Stderr, "[launcher] version pointer unavailable, using main branch core")
	return []string{cdn + "main/", raw + "main/"}
}
func recordedCoreVersion(here string) string {
	for _, d := range []string{here, execDir} {
		if d == "" {
			continue
		}
		if b, err := os.ReadFile(filepath.Join(d, ".core-version-"+coreName)); err == nil {
			if v := strings.TrimSpace(string(b)); v != "" {
				return v
			}
		}
	}
	return ""
}
func recordCoreVersion(here, ver string) {
	if ver == "" {
		return
	}
	for _, d := range []string{here, execDir} {
		if d == "" {
			continue
		}
		if os.WriteFile(filepath.Join(d, ".core-version-"+coreName), []byte(ver+"\n"), 0644) == nil {
			return
		}
	}
}
func decrypt(buf []byte) ([]byte, error) {
	if len(buf) < 49 {
		return nil, fmt.Errorf("core package too short")
	}
	key := sha256.Sum256([]byte(appPath()))
	nonce, tag, data := buf[:16], buf[16:48], buf[48:]
	mac := hmac.New(sha256.New, key[:])
	mac.Write(nonce)
	mac.Write(data)
	if !hmac.Equal(mac.Sum(nil), tag) {
		return nil, fmt.Errorf("integrity check failed")
	}
	out := make([]byte, len(data))
	for i, c := 0, uint32(0); i < len(data); i, c = i+32, c+1 {
		ctr := make([]byte, 4)
		binary.BigEndian.PutUint32(ctr, c)
		m := hmac.New(sha256.New, key[:])
		m.Write(nonce)
		m.Write(ctr)
		ks := m.Sum(nil)
		for j := 0; j < 32 && i+j < len(data); j++ {
			out[i+j] = data[i+j] ^ ks[j]
		}
	}
	zr, err := gzip.NewReader(bytes.NewReader(out))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(io.LimitReader(zr, 64*1024*1024))
}
func validCore(p string) bool {
	st, err := os.Stat(p)
	if err != nil || !st.Mode().IsRegular() || st.Size() < 4096 || st.Size() > 64*1024*1024 {
		return false
	}
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	head := make([]byte, 4)
	if _, err := io.ReadFull(f, head); err != nil {
		return false
	}
	return head[0] == 0x7f && head[1] == 'E' && head[2] == 'L' && head[3] == 'F'
}
func downloadCorePlain(bases []string) []byte {
	for _, base := range bases {
		logf("[launcher] downloading core...")
		buf, err := httpGet(base+datMap[coreName], 120*time.Second, 64*1024*1024)
		if err != nil || len(buf) > 64*1024*1024 {
			continue
		}
		plain, err := decrypt(buf)
		if err != nil {
			fmt.Fprintln(os.Stderr, "[launcher] decrypt failed: "+err.Error())
			continue
		}
		if len(plain) < 4096 || plain[0] != 0x7f || plain[1] != 'E' || plain[2] != 'L' || plain[3] != 'F' {
			fmt.Fprintln(os.Stderr, "[launcher] decrypt failed: decrypted core is not a valid ELF")
			continue
		}
		return plain
	}
	return nil
}
func replaceLocalCore(local string, plain []byte) bool {
	var staged string
	for i := 0; i < 20 && staged == ""; i++ {
		cand := filepath.Join(filepath.Dir(local), ".core-"+randHex(4)+".tmp")
		if err := writeExclusive(cand, plain, 0755); err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return false
		}
		staged = cand
	}
	if staged == "" {
		return false
	}
	if err := os.Rename(staged, local); err != nil {
		os.Remove(staged)
		return false
	}
	os.Chmod(local, 0755)
	return true
}
func stageDownloaded(destDir string, plain []byte) string {
	if os.MkdirAll(destDir, 0755) != nil {
		return ""
	}
	for i := 0; i < 20; i++ {
		cand := filepath.Join(destDir, randName(destDir))
		if err := writeExclusive(cand, plain, 0755); err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return ""
		}
		return cand
	}
	return ""
}
func ensureCore(here string, softFail bool) bool {
	destDir := execDir
	if destDir == "" {
		destDir = here
	}
	local := filepath.Join(here, coreName)
	localValid := ""
	for _, cand := range []string{local, filepath.Join(destDir, coreName)} {
		if _, err := os.Stat(cand); err == nil {
			if validCore(cand) {
				localValid = cand
				break
			}
			fmt.Fprintf(os.Stderr, "[launcher] existing core %s invalid, removing and re-downloading\n", cand)
			os.Remove(cand)
		}
	}
	useLocal := func() bool {
		binPath = localValid
		downloaded = false
		if coreName == "servws" {
			corePlain, _ = os.ReadFile(localValid)
		}
		return true
	}
	if localValid != "" && len(strings.TrimSpace(cfg("APP_PATH"))) < 12 {
		return useLocal()
	}
	appPath()
	bases := coreBases()
	if localValid != "" {
		if coreVersion == "" || recordedCoreVersion(here) == coreVersion {
			return useLocal()
		}
		plain := downloadCorePlain(bases)
		if plain == nil {
			fmt.Fprintln(os.Stderr, "[launcher] core update failed, using local core")
			return useLocal()
		}
		if replaceLocalCore(local, plain) {
			recordCoreVersion(here, coreVersion)
			logf("[launcher] core updated to %s", coreVersion)
			binPath = local
			downloaded = false
			if coreName == "servws" {
				corePlain = plain
			}
			return true
		}
		if coreName == "servws" {
			binPath = localValid
			downloaded = false
			corePlain = plain
			return true
		}
		if dest := stageDownloaded(destDir, plain); dest != "" {
			binPath = dest
			downloaded = true
			return true
		}
		return useLocal()
	}
	plain := downloadCorePlain(bases)
	if plain == nil {
		fmt.Fprintln(os.Stderr, "ERROR: core download failed")
		if softFail {
			return false
		}
		os.Exit(1)
		return false
	}
	recordCoreVersion(here, coreVersion)
	if coreName == "servws" {
		binPath = local
		downloaded = true
		corePlain = plain
		logf("[launcher] core ready")
		return true
	}
	dest := stageDownloaded(destDir, plain)
	if dest == "" {
		fmt.Fprintln(os.Stderr, "ERROR: core download failed")
		if softFail {
			return false
		}
		os.Exit(1)
		return false
	}
	binPath = dest
	downloaded = true
	logf("[launcher] core ready")
	return true
}
func stageCore(here string) bool {
	if coreName == "servws" && corePlain != nil && downloaded {
		if _, err := os.Stat(binPath); err != nil {
			execPath = binPath
			return true
		}
	}
	if st, err := os.Stat(binPath); err == nil {
		os.Chmod(binPath, st.Mode()|0111)
	}
	if !probeExecDir(filepath.Dir(binPath)) {
		if execDir == "" {
			fmt.Fprintln(os.Stderr, "[memexec] core: no writable+executable dir found")
			return false
		}
		data, err := os.ReadFile(binPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "[memexec] core: cannot stage executable copy")
			return false
		}
		var copyPath string
		for i := 0; i < 20 && copyPath == ""; i++ {
			cand := filepath.Join(execDir, randName(execDir))
			if err := writeExclusive(cand, data, 0755); err != nil {
				if errors.Is(err, os.ErrExist) {
					continue
				}
				break
			}
			copyPath = cand
		}
		if copyPath == "" {
			fmt.Fprintln(os.Stderr, "[memexec] core: cannot stage executable copy")
			return false
		}
		binPath = copyPath
		downloaded = true
	}
	execPath = binPath
	linkDir := execDir
	if linkDir == "" {
		linkDir = filepath.Join(here, cacheName())
	}
	if os.MkdirAll(linkDir, 0755) == nil {
		link := filepath.Join(linkDir, "sh")
		if st, err := os.Lstat(link); err == nil && st.Mode()&os.ModeSymlink != 0 {
			if target, err := os.Readlink(link); err == nil && target != binPath {
				os.Remove(link)
			}
		}
		if _, err := os.Lstat(link); err != nil {
			os.Symlink(binPath, link)
		}
		if real, err := filepath.EvalSymlinks(link); err == nil {
			if realBin, err := filepath.EvalSymlinks(binPath); err == nil && real == realBin {
				execPath = link
			}
		}
	}
	return true
}
func ensureFileCore(here string) bool {
	if _, err := os.Stat(binPath); err == nil {
		return stageCore(here)
	}
	if coreName == "servws" && corePlain != nil {
		if execDir == "" {
			return false
		}
		prevBin, prevExec := binPath, execPath
		if err := os.MkdirAll(execDir, 0755); err != nil {
			return false
		}
		var dest string
		for i := 0; i < 20 && dest == ""; i++ {
			cand := filepath.Join(execDir, randName(execDir))
			if err := writeExclusive(cand, corePlain, 0755); err != nil {
				if errors.Is(err, os.ErrExist) {
					continue
				}
				return false
			}
			dest = cand
		}
		if dest == "" {
			return false
		}
		binPath = dest
		if stageCore(here) {
			return true
		}
		os.Remove(dest)
		binPath, execPath = prevBin, prevExec
		return false
	}
	return false
}
func spawnFileCore(here string, envList []string) (*exec.Cmd, io.ReadCloser, io.ReadCloser, error) {
	prevBin, prevExec := binPath, execPath
	_, statErr := os.Stat(binPath)
	existed := statErr == nil
	if !ensureFileCore(here) {
		return nil, nil, nil, fmt.Errorf("core file staging failed")
	}
	staged := binPath
	fail := func(err error) (*exec.Cmd, io.ReadCloser, io.ReadCloser, error) {
		if staged != "" && (staged != prevBin || !existed) {
			os.Remove(staged)
		}
		binPath, execPath = prevBin, prevExec
		return nil, nil, nil, err
	}
	cmd := exec.Command(execPath, os.Args[1:]...)
	cmd.Env = envList
	cmd.Dir = here
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fail(err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return fail(err)
	}
	if err := cmd.Start(); err != nil {
		return fail(err)
	}
	logf("[memexec] core: exec method: file, pid=%d", cmd.Process.Pid)
	return cmd, stdout, stderr, nil
}
func memfdCreate(name string) (int, error) {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return -1, err
	}
	var nr uintptr
	switch runtime.GOARCH {
	case "amd64":
		nr = 319
	case "arm64":
		nr = 279
	default:
		return -1, syscall.ENOSYS
	}
	var lastErr syscall.Errno
	for _, flags := range []uintptr{1 | 0x10, 1} {
		fd, _, e := syscall.Syscall(nr, uintptr(unsafe.Pointer(p)), flags, 0)
		if e == 0 {
			return int(fd), nil
		}
		lastErr = e
	}
	return -1, lastErr
}
const memexecPyScript = `import os,subprocess,sys,json,signal
scope=sys.argv[1]
try:
 args=json.loads(sys.argv[2]); opt=json.loads(sys.argv[3])
 if not isinstance(args,list) or not isinstance(opt,dict): raise ValueError
except Exception:
 args=sys.argv[2:]; opt={}
def log(tag,msg):
 print("[memexec] %s: %s"%(scope,tag+": "+msg if msg else tag),flush=True)
r=subprocess.run([sys.executable,"-c","print(1)"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
if r.returncode!=0:
 log("python fallback unavailable","probe failed rc="+str(r.returncode))
 raise SystemExit(1)
env=opt.get("env") or os.environ.copy()
def run(fd,tag):
 try:
  argv=([opt["argv0"]] if opt.get("argv0") else (["/proc/self/fd/"+str(fd)] if opt.get("argv0_path") else ["sh"]))+args
  p=subprocess.Popen(argv,executable="/proc/self/fd/"+str(fd),pass_fds=(fd,),env=env,cwd=opt.get("cwd") or None,start_new_session=True)
  def fwd(sig,frm):
   try: p.send_signal(sig)
   except Exception: pass
  signal.signal(signal.SIGTERM,fwd)
  signal.signal(signal.SIGINT,fwd)
  log("python fallback ok","via "+tag+", pid="+str(p.pid))
  return p
 except Exception as e:
  log("python fallback failed","via "+tag+": "+str(e))
  return None
p=run(3,"fd3")
if p is not None: sys.exit(p.wait())
fd=None
for flags in (0x10,0):
 try:
  fd=os.memfd_create("memexec",flags)
  break
 except Exception: continue
if fd is None:
 log("python fallback unavailable","memfd_create unavailable")
 raise SystemExit(1)
try:
 os.lseek(3,0,os.SEEK_SET)
 while True:
  b=os.read(3,65536)
  if not b: break
  mv=memoryview(b)
  while mv: mv=mv[os.write(fd,mv):]
 os.lseek(fd,0,os.SEEK_SET)
except Exception as e:
 log("python fallback failed","copy: "+str(e))
 raise SystemExit(1)
p=run(fd,"memfd flags="+str(flags))
if p is not None: sys.exit(p.wait())
raise SystemExit(1)`

func spawnPythonCore(here string, envList []string, f *os.File) (*exec.Cmd, io.ReadCloser, io.ReadCloser, error) {
	var bin string
	for _, b := range []string{"python3", "python"} {
		if err := exec.Command(b, "-c", "print(1)").Run(); err == nil {
			bin = b
			break
		}
	}
	if bin == "" {
		fmt.Fprintln(os.Stderr, "[memexec] core: python fallback unavailable: no python interpreter")
		return nil, nil, nil, errors.New("no python interpreter")
	}
	args := append([]string{"-c", memexecPyScript, "core"}, os.Args[1:]...)
	cmd := exec.Command(bin, args...)
	cmd.Env = append(append([]string{}, envList...), "_CORE_FD=3")
	cmd.Dir = here
	cmd.ExtraFiles = []*os.File{f}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, nil, err
	}
	return cmd, stdout, stderr, nil
}

func spawnMemoryCore(here string, envList []string) (*exec.Cmd, io.ReadCloser, io.ReadCloser, error) {
	fd, err := memfdCreate("sh")
	if err != nil {
		return nil, nil, nil, err
	}
	f := os.NewFile(uintptr(fd), "sh")
	if err := writeAll(f, corePlain); err != nil {
		f.Close()
		return nil, nil, nil, err
	}
	if err := f.Chmod(0755); err != nil {
		f.Close()
		return nil, nil, nil, err
	}
	cmd := exec.Command("/proc/self/fd/3", os.Args[1:]...)
	cmd.Args[0] = "sh"
	cmd.Env = append(append([]string{}, envList...), "_CORE_FD=3")
	cmd.Dir = here
	cmd.ExtraFiles = []*os.File{f}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		f.Close()
		return nil, nil, nil, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		f.Close()
		return nil, nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "[memexec] core: exec failed: %v\n", err)
		fb, so, se, ferr := spawnPythonCore(here, envList, f)
		f.Close()
		return fb, so, se, ferr
	}
	f.Close()
	logf("[memexec] core: exec method: memfd, pid=%d", cmd.Process.Pid)
	return cmd, stdout, stderr, nil
}
func indexHTML(here string) []byte {
	if data, err := os.ReadFile(filepath.Join(here, "index.html")); err == nil {
		return data
	}
	zr, err := gzip.NewReader(bytes.NewReader(htmlGz))
	if err != nil {
		return []byte("Hello world!")
	}
	data, err := io.ReadAll(zr)
	if err != nil {
		return []byte("Hello world!")
	}
	if coreName == "servws" || !disableWeb() {
		writeExclusive(filepath.Join(here, "index.html"), data, 0644)
	}
	return data
}
func parsePort(v string) (int, bool) {
	s := strings.TrimSpace(v)
	if s == "" {
		return 0, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, false
	}
	return n, true
}
func webPort() (int, bool) {
	for _, k := range []string{"PORT", "SERVER_PORT"} {
		if n, ok := parsePort(cfg(k)); ok {
			return n, true
		}
	}
	return 3000, true
}
func disableWeb() bool {
	switch strings.ToLower(strings.TrimSpace(cfg("DISABLE_WEB"))) {
	case "true", "1", "yes", "on":
		return true
	}
	return false
}
func webOn() bool {
	if coreName == "servws" {
		return false
	}
	return !disableWeb()
}
func startWeb(here string, env map[string]string) {
	if !webOn() {
		return
	}
	n, _ := webPort()
	port := strconv.Itoa(n)
	subPath := "/" + strings.Trim(envOr("SUB_PATH", "800"), "/")
	subDir := execDir
	if subDir == "" {
		subDir = filepath.Join(here, cacheName())
	}
	subFile := filepath.Join(subDir, "sub.txt")
	html := indexHTML(here)
	xhPath := ""
	if len(env["UUID"]) >= 8 {
		xhPath = "/" + env["UUID"][:8]
	}
	var proxy *httputil.ReverseProxy
	if coreName == "servxy" {
		target, _ := url.Parse("http://127.0.0.1:51005")
		proxy = httputil.NewSingleHostReverseProxy(target)
		proxy.FlushInterval = -1
		proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(502)
			w.Write([]byte("Bad Gateway"))
		}
	}
	mime := map[string]string{".html": "text/html; charset=utf-8", ".htm": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".txt": "text/plain; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp", ".ico": "image/x-icon", ".woff2": "font/woff2"}
	notFound := []byte("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>404 Not Found</title></head><body><h1>Not Found</h1><p>The requested URL was not found on this server.</p></body></html>")
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		urlPath := r.URL.Path
		if coreName == "servxy" && proxy != nil && len(xhPath) > 1 && (urlPath == xhPath || strings.HasPrefix(urlPath, xhPath+"/")) {
			proxy.ServeHTTP(w, r)
			return
		}
		send := func(code int, ctype string, body []byte) {
			w.Header().Set("Content-Type", ctype)
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.WriteHeader(code)
			if r.Method != "HEAD" {
				w.Write(body)
			}
		}
		switch {
		case urlPath == "/" || urlPath == "/index.html":
			send(200, "text/html; charset=utf-8", html)
		case urlPath == subPath:
			data, err := os.ReadFile(subFile)
			if err != nil {
				send(503, "text/plain; charset=utf-8", []byte("Subscription content not yet available, please try again later."))
				return
			}
			sub := string(data)
			compact := strings.Join(strings.Fields(sub), "")
			if plain, err := base64.StdEncoding.DecodeString(compact); err == nil && compact != "" {
				host := r.Host
				if h, _, err := net.SplitHostPort(host); err == nil {
					host = h
				} else {
					host = strings.Trim(host, "[]")
				}
				replaced := string(plain)
				if !validHost(host) {
					host = ""
				}
				if host != "" {
					bracketed := host
					if strings.Contains(host, ":") {
						bracketed = "[" + host + "]"
					}
					replaced = strings.ReplaceAll(replaced, "__HOSTNAME__", host)
					replaced = strings.ReplaceAll(replaced, "@__host__:", "@"+bracketed+":")
					replaced = strings.ReplaceAll(replaced, "@__HOST__:", "@"+bracketed+":")
					replaced = strings.ReplaceAll(replaced, "__host__", host)
					replaced = strings.ReplaceAll(replaced, "__HOST__", host)
				}
				seen := map[string]bool{}
				var lines []string
				for _, raw := range strings.Split(replaced, "\n") {
					line := strings.TrimSpace(raw)
					if line == "" || strings.Contains(line, "__host__") || strings.Contains(line, "__HOST__") || strings.Contains(line, "__HOSTNAME__") || seen[line] {
						continue
					}
					seen[line] = true
					lines = append(lines, line)
				}
				out := ""
				if len(lines) > 0 {
					out = strings.Join(lines, "\n") + "\n"
				}
				sub = base64.StdEncoding.EncodeToString([]byte(out))
			}
			send(200, "text/plain; charset=utf-8", []byte(sub))
		case r.Method != "GET" && r.Method != "HEAD":
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(405)
		default:
			camoDir := here
			clean := filepath.Clean("/" + urlPath)
			hidden := false
			for _, seg := range strings.Split(clean, "/") {
				if strings.HasPrefix(seg, ".") && seg != "." && seg != ".." {
					hidden = true
				}
			}
			serveFile := func(fp string, status int) bool {
				real, err := filepath.EvalSymlinks(fp)
				if err != nil {
					return false
				}
				camoReal, err := filepath.EvalSymlinks(camoDir)
				if err != nil || (real != camoReal && !strings.HasPrefix(real, camoReal+string(os.PathSeparator))) {
					return false
				}
				ctype, ok := mime[strings.ToLower(filepath.Ext(fp))]
				if !ok {
					return false
				}
				data, err := os.ReadFile(real)
				if err != nil {
					return false
				}
				if strings.ToLower(filepath.Ext(fp)) == ".html" {
					w.Header().Set("Cache-Control", "no-cache")
				} else {
					w.Header().Set("Cache-Control", "public, max-age=86400")
				}
				send(status, ctype, data)
				return true
			}
			if !hidden {
				file := filepath.Join(camoDir, clean)
				if serveFile(file, 200) || serveFile(filepath.Join(file, "index.html"), 200) {
					return
				}
			}
			if serveFile(filepath.Join(camoDir, "404.html"), 404) {
				return
			}
			send(404, "text/html; charset=utf-8", notFound)
		}
	})
	ln, err := net.Listen("tcp", ":"+port)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[web] server error: %s\n", err)
		return
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 60 * time.Second, IdleTimeout: 65 * time.Second}
	go srv.Serve(ln)
	logf("[web] server listening on %s, page at %s", port, subPath)
}
func envOr(k, d string) string {
	if v := cfg(k); v != "" {
		return v
	}
	return d
}
func main() {
	exe, _ := os.Executable()
	here := filepath.Dir(exe)
	if wd, err := os.Getwd(); err == nil && os.Getenv("LAUNCHER_HOME") == "" {
		if _, err := os.Stat(filepath.Join(wd, "index.html")); err == nil {
			here = wd
		}
	}
	if h := os.Getenv("LAUNCHER_HOME"); h != "" {
		here = h
	}
	resolved = map[string]string{}
	for k, v := range readDotX(here) {
		if v != "" {
			resolved[k] = v
		}
	}
	for _, kv := range os.Environ() {
		if i := strings.Index(kv, "="); i >= 0 && kv[i+1:] != "" {
			resolved[kv[:i]] = kv[i+1:]
		}
	}
	showLog = truthy(cfg("SHOW_LOG"))
	if strings.TrimSpace(cfg("APP_NAME")) != "" && !strings.EqualFold(strings.TrimSpace(cfg("APP_NAME")), "server") {
		html := indexHTML(here)
		n, _ := webPort()
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" || r.URL.Path == "/index.html" {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Write(html)
			} else {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(404)
				w.Write([]byte("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>"))
			}
		})
		logf("[web] static server listening on %d", n)
		if err := http.ListenAndServe(":"+strconv.Itoa(n), mux); err != nil {
			fmt.Fprintf(os.Stderr, "[web] server error: %s\n", err)
			os.Exit(1)
		}
		return
	}
	sel := map[string]string{"1": "servws", "2": "servsb", "3": "servxy", "ws": "servws", "sb": "servsb", "xy": "servxy"}
	coreEnv := strings.ToLower(strings.TrimSpace(cfg("CORE")))
	if coreEnv == "" || coreEnv == "0" || coreEnv == "auto" {
		var found []string
		for _, n := range []string{"servws", "servsb", "servxy"} {
			if st, err := os.Stat(filepath.Join(here, n)); err == nil && !st.IsDir() {
				found = append(found, n)
			}
		}
		if len(found) == 1 {
			coreName = found[0]
		}
	} else if v, ok := sel[coreEnv]; ok {
		coreName = v
	} else {
		coreName = coreEnv
	}
	if coreName == "" {
		fmt.Fprintln(os.Stderr, "ERROR: CORE config error")
		os.Exit(1)
	}
	if _, ok := datMap[coreName]; !ok {
		fmt.Fprintln(os.Stderr, "ERROR: CORE config error")
		os.Exit(1)
	}
	if strings.TrimSpace(cfg("UUID")) == "11111111-1111-1111-1111-111111111111" {
		fmt.Fprintln(os.Stderr, "ERROR: config error")
		os.Exit(2)
	}
	if coreName != "servws" && !truthy(cfg("DISABLE_ARGO")) {
		if strings.TrimSpace(cfg("ARGO_AUTH")) == strings.Repeat("1", 120) {
			fmt.Fprintln(os.Stderr, "ERROR: config error")
			os.Exit(2)
		}
		if strings.TrimSpace(cfg("ARGO_DOMAIN")) == "your.domain.com" {
			fmt.Fprintln(os.Stderr, "ERROR: config error")
			os.Exit(2)
		}
	}
	logf("[launcher] core=%s", coreName)
	os.Chdir(here)
	execDir = pickExecDir(here)
	ensureCore(here, false)
	indexHTML(here)
	if !(coreName == "servws" && corePlain != nil) && !stageCore(here) {
		os.Exit(1)
	}
	env := map[string]string{}
	for _, kv := range os.Environ() {
		if i := strings.Index(kv, "="); i >= 0 {
			env[kv[:i]] = kv[i+1:]
		}
	}
	for k, v := range resolved {
		if env[k] == "" {
			env[k] = v
		}
	}
	delete(env, "APP_PATH")
	delete(env, "APP_NAME")
	delete(env, "CORE")
	if env["NODE_HOST"] == "1.2.3.4" {
		env["NODE_HOST"] = ""
	}
	env["SHOW_LOG"] = "false"
	if showLog {
		env["SHOW_LOG"] = "true"
	}
	for _, k := range []string{"DISABLE_NZ", "DISABLE_ARGO", "CLEAR_CACHE"} {
		if v, ok := env[k]; ok {
			env[k] = normBool(v)
		}
	}
	if coreName == "servws" && env["UUID"] == "" {
		fmt.Fprintln(os.Stderr, "ERROR: UUID config error")
		os.Exit(2)
	}
	if env["UUID"] != "" && !uuidRe.MatchString(env["UUID"]) {
		fmt.Fprintln(os.Stderr, "ERROR: UUID config error")
		os.Exit(2)
	}
	if env["UUID"] == "" {
		cacheDir := execDir
		if cacheDir == "" {
			cacheDir = here
		}
		cacheFile := filepath.Join(cacheDir, ".uuid-cache")
		cached := ""
		if data, err := os.ReadFile(cacheFile); err == nil {
			cached = strings.TrimSpace(string(data))
		}
		if uuidRe.MatchString(cached) {
			env["UUID"] = cached
		} else {
			b := make([]byte, 16)
			rand.Read(b)
			b[6] = (b[6] & 0x0f) | 0x40
			b[8] = (b[8] & 0x3f) | 0x80
			env["UUID"] = fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
			os.MkdirAll(cacheDir, 0755)
			for i := 0; i < 20; i++ {
				tmp := cacheFile + "." + randHex(4) + ".tmp"
				if err := writeExclusive(tmp, []byte(env["UUID"]), 0600); err != nil {
					if errors.Is(err, os.ErrExist) {
						continue
					}
					break
				}
				os.Rename(tmp, cacheFile)
				break
			}
		}
	}
	env["CACHE_DIR"] = cacheName()
	webEnabled := webOn()
	if coreName == "servws" {
		n, _ := webPort()
		env["WEB_PORT"] = strconv.Itoa(n)
		delete(env, "PORT")
		delete(env, "SERVER_PORT")
	}
	delete(env, "XHTTP_PORT")
	if coreName == "servxy" && !webEnabled {
		env["DISABLE_XHTTP"] = "1"
	} else {
		delete(env, "DISABLE_XHTTP")
	}
	if !webEnabled && coreName != "servws" {
		plat := ""
		for _, k := range []string{"PORT", "SERVER_PORT"} {
			if n, ok := parsePort(cfg(k)); ok {
				plat = strconv.Itoa(n)
				break
			}
		}
		delete(env, "PORT")
		delete(env, "SERVER_PORT")
		if env["S5_PORT"] == "" {
			env["S5_PORT"] = plat
		}
		if env["HY2_PORT"] == "" {
			env["HY2_PORT"] = plat
		}
	}
	if webEnabled {
		delete(env, "PORT")
		delete(env, "SERVER_PORT")
		if _, ok := env["S5_PORT"]; !ok {
			env["S5_PORT"] = ""
		}
		if _, ok := env["HY2_PORT"]; !ok {
			env["HY2_PORT"] = ""
		}
	}
	startWeb(here, env)
	clearCache := true
	if v, ok := env["CLEAR_CACHE"]; ok {
		clearCache = v == "true"
	}
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		for sig := range sigCh {
			num := int32(15)
			if sig == syscall.SIGINT {
				num = 2
			}
			childMu.Lock()
			c := child
			childMu.Unlock()
			if !terminating.CompareAndSwap(0, num) {
				if c != nil && c.Process != nil {
					c.Process.Kill()
				}
				os.Exit(128 + int(num))
			}
			if c != nil && c.Process != nil {
				c.Process.Signal(syscall.SIGTERM)
				time.AfterFunc(10*time.Second, func() { c.Process.Kill() })
			} else {
				os.Exit(128 + int(num))
			}
		}
	}()
	envList := make([]string, 0, len(env))
	for k, v := range env {
		envList = append(envList, k+"="+v)
	}
	fails := 0
	wsMemOnly := false
	for {
		if terminating.Load() != 0 {
			os.Exit(128 + int(terminating.Load()))
		}
		if _, err := os.Stat(binPath); err != nil && corePlain == nil {
			logf("[launcher] core file missing (CLEAR_CACHE), re-downloading...")
			if !ensureCore(here, true) || !stageCore(here) {
				fmt.Fprintln(os.Stderr, "[guard] core re-download failed")
				os.Exit(1)
			}
		}
		if terminating.Load() != 0 {
			os.Exit(128 + int(terminating.Load()))
		}
		start := time.Now()
		var cmd *exec.Cmd
		var preStdout, preStderr io.ReadCloser
		mem := false
		started := false
		startErr := ""
		if coreName == "servws" && corePlain != nil {
			if !wsMemOnly {
				if execDir == "" {
					wsMemOnly = true
					fmt.Fprintln(os.Stderr, "[memexec] core: using memfd memory exec")
				} else {
					c, so, se, e := spawnFileCore(here, envList)
					if e == nil {
						cmd, preStdout, preStderr, started = c, so, se, true
					} else {
						wsMemOnly = true
						fmt.Fprintf(os.Stderr, "[memexec] core: exec failed: %s, falling back to memory exec\n", e.Error())
					}
				}
			}
			if cmd == nil {
				c, so, se, e := spawnMemoryCore(here, envList)
				if e == nil {
					cmd, preStdout, preStderr, mem, started = c, so, se, true, true
				} else {
					startErr = "[memexec] core: exec failed: " + e.Error()
				}
			}
		} else {
			cmd = exec.Command(execPath, os.Args[1:]...)
			cmd.Env = envList
			cmd.Dir = here
		}
		var tailMu sync.Mutex
		var tail []string
		pipe := func(r io.Reader) {
			buf := make([]byte, 8192)
			var line strings.Builder
			for {
				n, err := r.Read(buf)
				if n > 0 {
					if showLog {
						os.Stdout.Write(buf[:n])
					}
					for _, ch := range string(buf[:n]) {
						if ch == '\n' {
							tailMu.Lock()
							tail = append(tail, strings.TrimRight(line.String(), "\r"))
							if len(tail) > 40 {
								tail = tail[len(tail)-40:]
							}
							tailMu.Unlock()
							line.Reset()
						} else if line.Len() < 65536 {
							line.WriteRune(ch)
						}
					}
				}
				if err != nil {
					break
				}
			}
			if line.Len() > 0 {
				tailMu.Lock()
				tail = append(tail, line.String())
				tailMu.Unlock()
			}
		}
		var stdout, stderr io.ReadCloser
		var err error
		if started {
			stdout, stderr = preStdout, preStderr
		} else if startErr != "" {
			err = fmt.Errorf("%s", startErr)
		} else {
			stdout, _ = cmd.StdoutPipe()
			stderr, _ = cmd.StderrPipe()
			err = cmd.Start()
		}
		code := 1
		if err != nil {
			tail = append(tail, "[memexec] core: exec failed: "+err.Error())
		} else {
			childMu.Lock()
			child = cmd
			childMu.Unlock()
			exitCh := make(chan struct{})
			if !mem && clearCache && downloaded {
				files := []string{binPath}
				time.AfterFunc(5*time.Second, func() {
					select {
					case <-exitCh:
						return
					default:
					}
					for _, f := range files {
						if os.Remove(f) == nil {
							logf("[launcher] CLEAR_CACHE: removed downloaded core %s", f)
						}
					}
				})
			}
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); pipe(stdout) }()
			go func() { defer wg.Done(); pipe(stderr) }()
			err = cmd.Wait()
			close(exitCh)
			pipesDone := make(chan struct{})
			go func() { wg.Wait(); close(pipesDone) }()
			select {
			case <-pipesDone:
			case <-time.After(500 * time.Millisecond):
			}
			if err == nil {
				code = 0
			} else if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
				if code < 0 {
					code = 1
				}
			}
			childMu.Lock()
			child = nil
			childMu.Unlock()
		}
		if terminating.Load() != 0 {
			os.Exit(128 + int(terminating.Load()))
		}
		dur := time.Since(start).Seconds()
		if code == 0 && dur >= 300 {
			os.Exit(0)
		}
		if dur >= 300 {
			fails = 0
		}
		fails++
		fmt.Fprintf(os.Stderr, "[guard] core exited code=%d after %.0fs (%d/2), last output:\n", code, dur, fails)
		tailMu.Lock()
		lines := tail
		if len(lines) > 10 {
			lines = lines[len(lines)-10:]
		}
		for _, l := range lines {
			fmt.Fprintf(os.Stderr, "[guard]   %s\n", l)
		}
		tailMu.Unlock()
		if fails >= 2 {
			fmt.Fprintln(os.Stderr, "[guard] fuse blown, giving up")
			if code > 0 {
				os.Exit(code)
			}
			os.Exit(1)
		}
		wait := 5 << (fails - 1)
		fmt.Fprintf(os.Stderr, "[guard] restarting in %ds\n", wait)
		for waited := 0; waited < wait*5 && terminating.Load() == 0; waited++ {
			time.Sleep(200 * time.Millisecond)
		}
	}
}
