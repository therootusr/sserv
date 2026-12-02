package main

import (
  "sserv/internal/server"
  "sync"
  "flag"
  "fmt"
  "os"
  "sserv/pkg/util"
  "github.com/golang/glog"
)

func getHelpText() string {
  return `Usage: ./secure_server [options]

Options:
  --server_cert_file               (string, required)        Path to the server cert file (default: server/cert.pem)
  --server_key_file                (string, required)        Path to the server key file (default: server/key.pem)
  --server_host_port               (string)                  Host and port for the server to listen on (default: :443)
  --server_login_page_asset_dir    (string)                  Directory for login page assets (default: srv/www/)
  --server_asset_dir               (string)                  Directory for static assets (default: srv/www/static)
  --cookie_max_age_secs            (int)                     Maximum age of the cookie in seconds (default: 100)
  --server_post_login_landing_path (string, required)        Path to redirect to after login
  --min_new_pass_length            (int)                     Minimum characters required in the updated password
  --max_new_pass_length            (int)                     Maximum characters required in the updated password
  --max_num_login_fails_allowed    (int)                     Number of failed login attempts after which the server locks down 
  --log_encrypted_creds            (bool)                    Log the usernames/passwords submitted for login or a password change, encrypted with the master key (default: false)
  --master_key_file                (string)                  (PEM-PKIX format) Public key; required with --log_encrypted_creds
`
}

const (
  kServerCertFileFlagName             = "server_cert_file"
  kServerKeyFileFlagName              = "server_key_file"
  kServListenHostPortFlagName         = "server_host_port"
  kServAssetDirFlagName               = "server_asset_dir"
  kCookieMaxAgeFlagName               = "cookie_max_age_secs"
  kServerPostLoginLandingPathFlagName = "server_post_login_landing_path"
  kMinNewPassLenFlagName              = "min_new_pass_length"
  kMaxNewPassLenFlagName              = "max_new_pass_length"
  kNumLoginFailLimitFlagName          = "max_num_login_fails_allowed"
  kMasterKeyFileFlagName              = "master_key_file"
  kLogEncryptedCredsFlagName          = "log_encrypted_creds"
)

var (
  kServCertFile             = flag.String(kServerCertFileFlagName, "", "")
  kServKeyFile              = flag.String(kServerKeyFileFlagName, "", "")
  kServListenHostPort       = flag.String(kServListenHostPortFlagName, ":443", "")
  kServAssetsDir            = flag.String(kServAssetDirFlagName, "", "")
  kServCookieMaxAgeSecs     = flag.Int(kCookieMaxAgeFlagName, 100, "")
  kServPostLoginLandingPath = flag.String(kServerPostLoginLandingPathFlagName, "", "")
  kMinNewPassLen            = flag.Int(kMinNewPassLenFlagName, 32, "")
  kMaxNewPassLen            = flag.Int(kMaxNewPassLenFlagName, 500, "")
  kNumLoginFailLimit        = flag.Int(kNumLoginFailLimitFlagName, 100, "")
  kMasterKeyFile            = flag.String(kMasterKeyFileFlagName, "", "")
  kLogEncryptedCreds        = flag.Bool(kLogEncryptedCredsFlagName, false, "")
)

func init() {
  flag.Parse()
}

func checkFlagNonEmptyOrExit[T comparable](flagVal T, flagName string) {
  var zeroVal T
  if flagVal == zeroVal {
    // Write to stderr instead?
    fmt.Printf("\n'--%s' not supplied\n\n", flagName)
    fmt.Println(getHelpText())
    os.Exit(1)
  }
}

func validateOrExit() {
  checkFlagNonEmptyOrExit(*kServCertFile, kServerCertFileFlagName)
  checkFlagNonEmptyOrExit(*kServKeyFile, kServerCertFileFlagName)
  checkFlagNonEmptyOrExit(*kServAssetsDir, kServAssetDirFlagName)
  checkFlagNonEmptyOrExit(*kServPostLoginLandingPath, kServerPostLoginLandingPathFlagName)
  if *kLogEncryptedCreds {
    checkFlagNonEmptyOrExit(*kMasterKeyFile, kMasterKeyFileFlagName)
  }
}

func main() {
  validateOrExit()

  // Stays nil, i.e., the submitted credentials aren't logged in any form,
  // unless opted into.
  var encFn func(msg []byte) ([]byte, error)
  if *kLogEncryptedCreds {
    pubKey, err := util.LoadPublicKey(*kMasterKeyFile)
    if err != nil {
      // Write to stderr instead?
      fmt.Printf("failed to load the key %q: %s\n", *kMasterKeyFile,
        err.Error())
      os.Exit(1)
    }

    encFn = func(msg []byte) ([]byte, error) {
      numBytesEnc, encRes, err := util.PotentiallyLossyEncrypt(pubKey, msg)
      if err != nil {
        return nil, err
      }

      res := util.B64EncodeToString(encRes)
      // The part that doesn't fit the key is dropped; it must never be
      // logged in the clear.
      if numBytesEnc < len(msg) {
        glog.Warningf("%s\t\t(truncated to fit the master key)", res)
      }

      return []byte(res), nil
    }
  }

  serv := server.NewServer(*kServCertFile, *kServKeyFile,
    *kServListenHostPort, *kServAssetsDir, *kServPostLoginLandingPath,
    *kMinNewPassLen, *kMaxNewPassLen, *kNumLoginFailLimit,
    *kServCookieMaxAgeSecs, encFn)

  if err := serv.Start(); err != nil {
    panic(err)
  }

  wg := sync.WaitGroup{}
  wg.Add(1)
  // wait forever
  wg.Wait()
}
