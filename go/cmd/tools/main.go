package main

// Tool-CLI's pretty simple currently.
// However, if needed in the future, use libs like Cobra/urfave-cli.

import (
  "flag"
  "fmt"
  "os"
  "github.com/golang/glog"
  "sserv/pkg/util"
  "time"
)

// getHelpText returns the help text for the setup tool.
func getHelpText() string {
  return `Usage: 
setup_tool --op <operation> [--op_arg1 arg1-val]...
Operations:
    configure - First time configuration for the server
    ARGS:
        --in_dir (string):           Directory containing the static files to be served
        --out_dir (string):          Directory where the output files should be placed
        --pass_file (string):        File containing the password to encrypt the DEK with
        --min_pass_length (int):     Minimum length required of the password (default: 32)
        --url_dirname_root (string): root of the relative URI that will be used to access the resources
`
}

const (
  kOpModeFlagName         = "op"
  kInDirFlagName          = "in_dir"
  kOutDirFlagName         = "out_dir"
  kPassFileFlagName       = "pass_file"
  kMinPassLenFlagName     = "min_pass_length"
  kUrlDirnameRootFlagName = "url_dirname_root"
)

var (
  // --------------------------------------------------------------------------
  // op = configure
  // --------------------------------------------------------------------------

  kOpMode = flag.String(kOpModeFlagName, "",
    "Specify the operation. Options: 'configure'")
  kInDir = flag.String(kInDirFlagName, "",
    "Directory containing the static files to be served")
  kOutDir = flag.String(kOutDirFlagName, "",
    "Directory where the output files should be placed")
  kPassFile = flag.String(kPassFileFlagName, "",
    "File containing the password to encrypt the DEK with")
  // Default matches the server's default for --min_new_pass_length.
  kMinPassLen = flag.Int(kMinPassLenFlagName, 32,
    "Minimum length required of the password")
  kUrlDirnameRoot = flag.String(kUrlDirnameRootFlagName, "",
    "Root of the relative URI that will be used to access the resources")

  // --------------------------------------------------------------------------
  // [DEPRECATED] op = decrypt-rsa
  // --------------------------------------------------------------------------
  keyFile = flag.String("key_file", "",
    "File containing the key to decrypt using")
  cipherTextFile = flag.String("cipher_text_file", "", "encrypted text")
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
  checkFlagNonEmptyOrExit(*kInDir, kInDirFlagName)
  checkFlagNonEmptyOrExit(*kOutDir, kOutDirFlagName)
  checkFlagNonEmptyOrExit(*kPassFile, kPassFileFlagName)
  checkFlagNonEmptyOrExit(*kUrlDirnameRoot, kUrlDirnameRootFlagName)
}

func main() {
  validateOrExit()

  defer glog.Flush()

  switch *kOpMode {
  case "configure":
    glog.Infoln("configuring the server...")

    // fail fast if the pass file doesn't exist.
    pass, err := os.ReadFile(*kPassFile)
    if err != nil {
      wErr := fmt.Errorf("failed to read the pass file: %w", err)
      glog.Errorln(wErr.Error())
      os.Exit(1)
    }

    // The password is all that protects the DEK from an offline attack.
    if len(pass) < *kMinPassLen {
      errMsg := fmt.Sprintf("password too short: need at least %d bytes",
        *kMinPassLen)
      glog.Errorln(errMsg)
      // Also to stderr, as the logs may be going to a file.
      fmt.Fprintln(os.Stderr, "FATAL: "+errMsg)
      os.Exit(1)
    }

    start := time.Now()
    configure(*kInDir, *kOutDir, *kUrlDirnameRoot, pass)
    glog.Infof("Server configured in: %fs\n", time.Since(start).Seconds())

  // deprecated: use openssl cli utility instead.
  case "decrypt-rsa":
    if *keyFile == "" || *cipherTextFile == "" {
      glog.Errorf("--key_file: %s, --cipher_text_file: %s",
        *keyFile, *cipherTextFile)
      fmt.Println(getHelpText())
      os.Exit(1)
    }

    cipherText, err := os.ReadFile(*cipherTextFile)
    if err != nil {
      glog.Errorf("Failed to read --cipher_text_file: %s, %s",
        *cipherTextFile, err.Error())
      os.Exit(1)
    }

    _ /* decCipher */, err = util.B64DecodeString(string(cipherText))
    if err != nil {
      glog.Errorf(
        "Failed to decode cipher text --cipher_text_file: %q - error: %s",
        cipherText, err.Error())
      os.Exit(1)
    }

    // key, err := util.LoadPrivateKey(*keyFile)
    // var key *rsa.PrivateKey
    // res, err := util.DecryptWithPrivateKey(key, decCipher)
    if err != nil {
      glog.Errorln("Failed to decrypt:", err.Error())
      os.Exit(1)
    }

    glog.Infoln("result:", string("res"))
  default:
    glog.Errorln("Error: Unknown operation mode:", *kOpMode)
    fmt.Println(getHelpText())
    os.Exit(1)
  }
}
