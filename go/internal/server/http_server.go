package server

import (
  "crypto/tls"
  "errors"
  "fmt"
  "net/http"
  "sserv/pkg/util"
  "os"
  "github.com/golang/glog"
  "encoding/json"
  "io"
  "path/filepath"
  "crypto/sha256"
  "bytes"
  "time"
  "encoding/binary"
  "sync"
)

const (
  kSessionIdCookieName = "session-id"
  // Upper bound on the size of the login and the update-creds request
  // bodies; has to stay well above what '--max_new_pass_length' allows.
  kMaxReqBodyBytes = 64 << 10
)

type encryptorFnT func([]byte) ([]byte, error)

type Server struct {
  mux                       *http.ServeMux
  sessionKey                []byte
  hasher                    util.Hasher
  serverCertFile            string
  serverKeyFile             string
  assetsDir                 string
  postLoginLandingPath      string
  defaultLandingPath        string
  listenHostPort            string
  cookieMaxAgeSecs          int
  minNewPassLen             int
  maxNewPassLen             int
  maxNumFailedLoginsAllowed int
  // Optional: nil unless logging of the submitted credentials (in an
  // encrypted form) has been opted into.
  // allowed to be lossy (say due to a limit on encrypt-able plain text len)
  encryptorFn encryptorFnT

  numFailedLogins int
  mu              sync.Mutex
}

// ----------------------------------------------------------------------------

func NewServer(servCertFile, servKeyFile, servHostPort, assetsDir,
  postLoginLandingPath string, minNewPassLen, maxNewPassLen,
  maxNumFailedLogins, cookieMaxAgeSecs int,
  encFn encryptorFnT) *Server {
  serv := Server{}
  serv.serverCertFile = servCertFile
  serv.serverKeyFile = servKeyFile
  serv.assetsDir = assetsDir
  serv.postLoginLandingPath = postLoginLandingPath
  serv.defaultLandingPath = "/"
  serv.listenHostPort = servHostPort
  serv.minNewPassLen = minNewPassLen
  serv.maxNewPassLen = maxNewPassLen
  serv.maxNumFailedLoginsAllowed = maxNumFailedLogins
  serv.cookieMaxAgeSecs = cookieMaxAgeSecs
  serv.encryptorFn = encFn
  return &serv
}

// ----------------------------------------------------------------------------

type httpRespWriter struct {
  http.ResponseWriter
  statusCode int
}

func (rw *httpRespWriter) WriteHeader(code int) {
  rw.statusCode = code
  rw.ResponseWriter.WriteHeader(code)
}

// ----------------------------------------------------------------------------

func (serv *Server) interceptor(next http.HandlerFunc) http.HandlerFunc {
  return func(w http.ResponseWriter, r *http.Request) {
    serv.mu.Lock()
    failedLogins := serv.numFailedLogins
    serv.mu.Unlock()

    if failedLogins < serv.maxNumFailedLoginsAllowed {
      httpWriter := &httpRespWriter{ResponseWriter: w}
      next(httpWriter, r)

      // Only following APIs return 401; no over-counting:
      //   - "POST /login"
      //   - "PATCH /user/{id}/credentials"
      if httpWriter.statusCode == http.StatusUnauthorized {
        serv.mu.Lock()
        defer serv.mu.Unlock()
        serv.numFailedLogins++
      }

      return
    }

    // StatusLocked instead?
    w.WriteHeader(http.StatusTooManyRequests)
    m := "Server Locked: too many failed logins! Please contact admin."
    if _, err := w.Write([]byte(m)); err != nil {
      glog.Errorln("failed to write http response:", err.Error())
    }
    glog.Errorln(m)
  }
}

// ----------------------------------------------------------------------------

func (serv *Server) SetUpMux() {
  mux := http.NewServeMux()
  // magic strings?
  mux.HandleFunc("GET /", serv.serveLoginPage)
  // server favicon, index.html via go's embed pkg?
  mux.HandleFunc("GET /favicon.ico", serv.serveFavicon)
  mux.HandleFunc("POST /login", serv.interceptor(serv.login))
  mux.HandleFunc("PATCH /user/{id}/credentials",
    serv.interceptor(serv.updateUserCreds))
  mux.HandleFunc("GET /{page}/",
    serv.interceptor(serv.AuthMiddleware(serv.servePage)))
  serv.mux = mux
}

// ----------------------------------------------------------------------------

func (serv *Server) Start() error {
  serv.SetUpMux()

  serv.sessionKey = util.GenKey32()
  serv.hasher = util.NewHasher()

  cert, err := tls.LoadX509KeyPair(serv.serverCertFile, serv.serverKeyFile)
  if err != nil {
    return err
  }

  // Create a new TLS config with the certificate
  tlsConfig := &tls.Config{Certificates: []tls.Certificate{cert}}
  server := &http.Server{
    Addr:      serv.listenHostPort,
    Handler:   http.HandlerFunc(serv.mux.ServeHTTP),
    TLSConfig: tlsConfig,
  }

  fmt.Println("Starting server on https://" + serv.listenHostPort)
  if err := server.ListenAndServeTLS("", ""); err != nil {
    return err
  }

  return nil
}

// ----------------------------------------------------------------------------

func (serv *Server) setLoginCookie(w http.ResponseWriter, val []byte) {
  cookie := http.Cookie{}
  cookie.Name = kSessionIdCookieName
  cookie.MaxAge = /* 100s */ serv.cookieMaxAgeSecs // cookie.Expires not needed
  cookie.Secure = true
  cookie.HttpOnly = true
  cookie.SameSite = http.SameSiteStrictMode

  ts := time.Now().Add(
    time.Duration(serv.cookieMaxAgeSecs) * time.Second).Unix()
  tsByteSlice := make([]byte, 8)
  binary.LittleEndian.PutUint64(tsByteSlice, uint64(ts))
  cVal := append(tsByteSlice, val...)

  finalVal, err := util.EncryptBytes(cVal, serv.sessionKey)
  if err != nil {
    glog.Errorln("Internal error:", err.Error())
    http.Error(w, "Internal Error!", http.StatusInternalServerError)
    return
  }
  cookie.Value = util.B64EncodeToString(finalVal)

  http.SetCookie(w, &cookie)
}

// ----------------------------------------------------------------------------

func (serv *Server) validateUserOrFailReq(w http.ResponseWriter,
  _ /* username */, pass *string) ([]byte /* kek */, []byte /* dek */, error) {
  // TODO: checks around username
  sec, err := serv.readSec()
  if err != nil {
    glog.Errorln("server needs MANUAL reconfiguration!!!")
    http.Error(w, "Server misconfigured! Please contact admin.",
      http.StatusInternalServerError)
    return nil, nil, err
  }

  // TODO: improve obfuscation technique
  kek := serv.hasher.Hash(sec[:16] /* salt */, []byte(*pass))
  // no longer needed in-mem
  *pass = ""

  dek, err := util.DecryptBytes(sec[16:], kek)
  if err != nil {
    // Only expected err is failed decryption due to incorrect/changed pass
    wErr := fmt.Errorf("login failed: incorrect username or password: %w", err)
    http.Error(w, "Unauthorized: Incorrect username or password.",
      http.StatusUnauthorized)
    return nil, nil, wErr
  }

  return kek, dek, nil
}

// ----------------------------------------------------------------------------

// failReqBodyRead fails a request whose body couldn't be read: either it
// exceeded 'kMaxReqBodyBytes' or the read itself failed.
func failReqBodyRead(w http.ResponseWriter, err error) {
  var tooLargeErr *http.MaxBytesError
  if errors.As(err, &tooLargeErr) {
    glog.Errorln("request body too large:", err.Error())
    http.Error(w, "Bad Request", http.StatusBadRequest)
    return
  }

  glog.Errorln("failed to read request body:", err.Error())
  http.Error(w, "Internal Error", http.StatusInternalServerError)
}

// ----------------------------------------------------------------------------

// logEncrypted logs 'vals' in an encrypted form. It's a no-op unless the
// server was given an encryptor, i.e., the logging was opted into.
func (serv *Server) logEncrypted(reqTs int64, vals ...string) {
  if serv.encryptorFn == nil {
    return
  }

  for _, val := range vals {
    if encVal, err := serv.encryptorFn([]byte(val)); err == nil {
      glog.Warningf("[%d] %s", reqTs, encVal)
    }
  }
}

// ----------------------------------------------------------------------------

// login is the handler for password-based login
func (serv *Server) login(w http.ResponseWriter, r *http.Request) {
  reqBodyBytes, err := io.ReadAll(
    http.MaxBytesReader(w, r.Body, kMaxReqBodyBytes))
  if err != nil {
    failReqBodyRead(w, err)
    return
  }

  now := time.Now().Unix()
  glog.Warningf("[%d] Received new login request", now)

  var reqBody struct {
    Username string `json:"username"`
    Password string `json:"password"`
  }

  if err := json.NewDecoder(bytes.NewReader(reqBodyBytes)).Decode(
    &reqBody); err != nil {
    glog.Errorf("[%d] malformed request: %s", now, err.Error())
    http.Error(w, "Bad Request", http.StatusBadRequest)
    return
  }

  serv.logEncrypted(now, reqBody.Username, reqBody.Password)

  // Poor man's DDOS defense: only allow 1 login request at a time.
  // (login can be expensive due to hashing)
  // use another mutex for 'loginInProgress'?
  serv.mu.Lock()
  defer serv.mu.Unlock()

  kek, _, err := serv.validateUserOrFailReq(w, &reqBody.Username, &reqBody.
    Password)
  if err != nil {
    glog.Errorln("[%d] login failed:", now, err.Error())
    return
  }

  serv.setLoginCookie(w, kek)
  http.Redirect(w, r, serv.postLoginLandingPath, http.StatusSeeOther)
}

// ----------------------------------------------------------------------------

func (serv *Server) updateUserCreds(w http.ResponseWriter, r *http.Request) {
  reqBodyBytes, err := io.ReadAll(
    http.MaxBytesReader(w, r.Body, kMaxReqBodyBytes))
  if err != nil {
    failReqBodyRead(w, err)
    return
  }

  now := time.Now().Unix()
  glog.Warningf("[%d] Received request to update user creds", now)

  var reqBody struct {
    Username    string `json:"username"`
    CurrentPass string `json:"currentPass"`
    NewPass     string `json:"newPass"`
  }

  if err := json.NewDecoder(bytes.NewReader(reqBodyBytes)).Decode(
    &reqBody); err != nil {
    glog.Errorf("[%d] malformed request: %s", now, err.Error())
    http.Error(w, "Bad Request", http.StatusBadRequest)
    return
  }

  serv.logEncrypted(now, reqBody.Username, reqBody.CurrentPass,
    reqBody.NewPass)

  if len(reqBody.NewPass) < serv.minNewPassLen || len(reqBody.NewPass) > serv.maxNewPassLen {
    glog.Errorf("[%d] unsupported pass len: %d vs %d-%d", now,
      len(reqBody.NewPass), serv.minNewPassLen, serv.maxNewPassLen)
    http.Error(w, "Bad Request", http.StatusBadRequest)
    return
  }

  _, dek, err := serv.validateUserOrFailReq(w, &reqBody.Username, &reqBody.
    CurrentPass)
  if err != nil {
    glog.Errorf("[%d] unauthorized: no update to creds for %q: %s", now,
      reqBody.Username, err.Error())
    return
  }

  salt := util.SecureBytes(16)
  kek := serv.hasher.Hash(salt, []byte(reqBody.NewPass))
  sec, err := util.EncryptBytes(dek, kek)
  if err != nil {
    glog.Errorln("[%d] failed to encrypt sec: %s", now, err.Error())
    http.Error(w, "Internal Error", http.StatusInternalServerError)
    return
  }

  sec = append(salt, sec...)
  fpath := filepath.Join(serv.assetsDir, util.SecF())
  if util.AtomicWriteFile(fpath, bytes.NewReader(sec)) != nil {
    glog.Errorf("[%d] failed to write sec: %s", now, err.Error())
    http.Error(w, "Internal Error", http.StatusInternalServerError)
    return
  }

  // invalidate existing cookies? keep cookie TTL short for now.
  w.WriteHeader(http.StatusResetContent)
  if _, err := w.Write([]byte("Password changed successfully!")); err != nil {
    glog.Errorln("[%d] failed to write response: %s", now, err.Error())
    return
  }
}

// ----------------------------------------------------------------------------

// AuthMiddleware verifies the JWT token for protected routes
func (serv *Server) AuthMiddleware(next func(http.ResponseWriter,
  *http.Request, []byte)) http.HandlerFunc {
  return func(w http.ResponseWriter, r *http.Request) {
    cookie, err := r.Cookie(kSessionIdCookieName)
    if err != nil {
      glog.Errorln("could not get the session cookie:", err.Error())
      serv.redirectOnFailedAuth(w, r)
      return
    }

    decCookie, err := util.B64DecodeString(cookie.Value)
    if err != nil {
      glog.Errorf("invalid cookie %q: %s", cookie.Value, err.Error())
      serv.redirectOnFailedAuth(w, r)
      return
    }

    // Decryption is expected to fail only when:
    //   - Decryption can fail on server restart as 'sessionKey' would've
    //     been reset.
    //     - Let the client reauthenticate.
    cVal, err := util.DecryptBytes(decCookie, serv.sessionKey)
    if err != nil {
      glog.Errorf("invalid cookie %q: %s", cookie.Value, err.Error())
      serv.redirectOnFailedAuth(w, r)
      return
    }

    expiryTsRaw := cVal[:8]
    expiryTs := binary.LittleEndian.Uint64(expiryTsRaw)
    if time.Unix(int64(expiryTs), 0).Before(time.Now()) {
      glog.Errorln("cookie expired:", expiryTs, " - ", expiryTsRaw)
      serv.redirectOnFailedAuth(w, r)
      return
    }

    next(w, r, cVal[8:])
  }
}

// ----------------------------------------------------------------------------

func setNoCacheHeaders(w http.ResponseWriter) {
  // Set headers to prevent caching
  w.Header().Set(
    "Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
  w.Header().Set("Pragma", "no-cache")
  w.Header().Set("Expires", "0")
}

// ----------------------------------------------------------------------------

func (serv *Server) servePage(w http.ResponseWriter, r *http.Request,
  kek []byte) {
  // CONSIDER: Set some specific detail (say a header) in HTTP req so that only
  //           certain reqs are allowed (no control over static content being
  //           served, so need to intercept requests on the frontend for this?)

  if r.Method != http.MethodGet {
    glog.Warningln("Unsupported:")
    http.Error(w, "Not Found", http.StatusNotFound)
    return
  }

  sec, err := serv.readSec()
  if err != nil {
    // FATAL error: DEK file missing.
    glog.Errorln("server needs reconfiguration!!")
    http.Error(w, "Internal Error", http.StatusInternalServerError)
    return
  }

  dek, err := util.DecryptBytes(sec[16:], kek)
  if err != nil {
    // Only expected err is due to changed pass.
    glog.Errorln("Unauthorized:", err.Error())
    serv.redirectOnFailedAuth(w, r)
    return
  }

  setNoCacheHeaders(w)

  h := sha256.Sum256([]byte(r.URL.Path))
  fpath := filepath.Join(serv.assetsDir, util.B64EncodeToString(h[:]))
  serv.serveFile(fpath, w, func(f *os.File) (io.Reader, error) {
    // Decryption is expected to fail only if dek has itself changed.
    return util.DecryptStream(f, dek)
  })
}

// ----------------------------------------------------------------------------

func (serv *Server) serveFile(fpath string, w http.ResponseWriter,
  preProcFn func(file *os.File) (io.Reader, error)) {
  file, err := os.Open(fpath)
  defer file.Close()

  if err != nil {
    glog.Errorf("failed to open file %q: %s", fpath, err.Error())
    http.Error(w, "Not Found", http.StatusNotFound)
    return
  }

  var finalFile io.Reader
  if preProcFn == nil {
    finalFile = file
  } else {
    finalFile, err = preProcFn(file)
    if err != nil {
      glog.Errorf("failed to pre-process file %q: %s", fpath, err.Error())
      http.Error(w, "Internal Error", http.StatusInternalServerError)
      return
    }
  }

  if _, err := io.Copy(w, finalFile); err != nil {
    glog.Errorf("failed to send the HTTP resp %q: %s", fpath, err.Error())
    http.Error(w, "Internal Error", http.StatusInternalServerError)
    return
  }
}

// ----------------------------------------------------------------------------

func (serv *Server) readSec() ([]byte, error) {
  contents, err := os.ReadFile(filepath.Join(serv.assetsDir, util.SecF()))
  if err != nil {
    wErr := fmt.Errorf("failed to read sec file: %w", err)
    glog.Errorln(wErr.Error())
    return nil, wErr
  }

  return contents, nil
}

// ----------------------------------------------------------------------------

func (serv *Server) serveLoginPage(w http.ResponseWriter, _ *http.Request) {
  landingPage := filepath.Join(serv.assetsDir, "index.html")
  serv.serveFile(landingPage, w, nil)
}

// ----------------------------------------------------------------------------

func (serv *Server) serveFavicon(w http.ResponseWriter, _ *http.Request) {
  landingPage := filepath.Join(serv.assetsDir, "favicon.ico")
  serv.serveFile(landingPage, w, nil)
}

// ----------------------------------------------------------------------------

func (serv *Server) redirectOnFailedAuth(w http.ResponseWriter,
  r *http.Request) {
  http.Redirect(w, r, serv.defaultLandingPath, http.StatusSeeOther)
}
