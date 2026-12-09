package infrastructure

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/ancyloce/contelys-cloud-edge/internal/application"
)

// The secret files that the renderer reads from the secrets directory.
const (
	// ApplicationCertificateFile and ApplicationKeyFile are the certificate of the application
	// hostname, and AuthenticationCertificateFile and AuthenticationKeyFile that of the
	// authentication hostname. Each certificate must name its hostname (section 03).
	ApplicationCertificateFile    = "application.crt"
	ApplicationKeyFile            = "application.key"
	AuthenticationCertificateFile = "authentication.crt"
	AuthenticationKeyFile         = "authentication.key"
	// EdgeCertificateFile and EdgeKeyFile are Edge's own certificate, which carries the name edge and
	// serves the internal listener (section 07).
	EdgeCertificateFile = "edge.crt"
	EdgeKeyFile         = "edge.key"
	// TrustStoreFile is the installation's certificate authority. config.yaml names it at its
	// place in the container, and the renderer checks that it holds a certificate and hands it to
	// the instance of the trial load.
	TrustStoreFile = "ca.crt"
	// ValkeyPasswordFile is the password of Edge's user at Valkey, which the shared limits present
	// (section 05). It is read only when the instances file lists Valkey, so that a file without
	// Valkey is refused for that and not for a missing password.
	ValkeyPasswordFile = "valkey.password"
)

// Files reads the inputs from files and writes the outputs to files.
type Files struct{}

// Read implements application.Source. It decodes the files strictly; the application checks their
// rules.
func (Files) Read(req application.Request) (application.Inputs, error) {
	defaults, err := Defaults()
	if err != nil {
		return application.Inputs{}, err
	}
	var instances application.Instances
	if err := decodeStrict(req.Instances, &instances); err != nil {
		return application.Inputs{}, err
	}
	var installation application.Installation
	if err := decodeStrict(req.Installation, &installation); err != nil {
		return application.Inputs{}, err
	}
	fragments, err := ReadFragments(req.Fragments)
	if err != nil {
		return application.Inputs{}, err
	}
	contracts, err := ReadContracts(req.Contracts, fragments)
	if err != nil {
		return application.Inputs{}, err
	}
	secrets, err := readSecrets(req.Secrets, installation)
	if err != nil {
		return application.Inputs{}, err
	}
	if len(instances[application.ValkeySlug]) > 0 {
		if secrets.ValkeyPassword, err = readValkeyPassword(req.Secrets); err != nil {
			return application.Inputs{}, err
		}
	}
	return application.Inputs{
		Defaults:     defaults,
		Instances:    instances,
		Installation: installation,
		Fragments:    fragments,
		Contracts:    contracts,
		Secrets:      secrets,
		Revision:     req.Revision,
	}, nil
}

// decodeStrict decodes one YAML document and fails on a field that v does not declare.
func decodeStrict(path string, v any) error {
	content, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	decoder := yaml.NewDecoder(bytes.NewReader(content))
	decoder.KnownFields(true)
	if err := decoder.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// readValkeyPassword reads the password of Edge's user at Valkey: one line, which a newline may
// end.
func readValkeyPassword(dir string) (string, error) {
	content, err := os.ReadFile(filepath.Join(dir, ValkeyPasswordFile))
	if err != nil {
		return "", err
	}
	password := strings.TrimSuffix(string(content), "\n")
	if password == "" || strings.ContainsAny(password, "\r\n") {
		return "", fmt.Errorf("%s: the password of Edge's user at Valkey is one line that is not empty", ValkeyPasswordFile)
	}
	return password, nil
}

func readSecrets(dir string, installation application.Installation) (application.Secrets, error) {
	read := func(name string) (string, error) {
		content, err := os.ReadFile(filepath.Join(dir, name))
		return string(content), err
	}
	// pair reads a certificate and its key, and checks that they belong together.
	pair := func(certificateFile, keyFile string) (string, string, *x509.Certificate, error) {
		certificate, err := read(certificateFile)
		if err != nil {
			return "", "", nil, err
		}
		key, err := read(keyFile)
		if err != nil {
			return "", "", nil, err
		}
		chain, err := tls.X509KeyPair([]byte(certificate), []byte(key))
		if err != nil {
			return "", "", nil, fmt.Errorf("%s and %s: %w", certificateFile, keyFile, err)
		}
		return certificate, key, chain.Leaf, nil
	}
	// public reads the pair of a public hostname, whose certificate must name it, so that a swapped
	// or a wrong certificate fails the rendering and never reaches a browser. An empty hostname is
	// an error of the installation file, which the application reports.
	public := func(certificateFile, keyFile, hostname string) (string, string, error) {
		certificate, key, leaf, err := pair(certificateFile, keyFile)
		if err != nil {
			return "", "", err
		}
		if hostname != "" {
			if err := leaf.VerifyHostname(hostname); err != nil {
				return "", "", fmt.Errorf("%s does not name the hostname %s: %w", certificateFile, hostname, err)
			}
		}
		return certificate, key, nil
	}
	applicationCertificate, applicationKey, err := public(ApplicationCertificateFile, ApplicationKeyFile, installation.ApplicationHostname)
	if err != nil {
		return application.Secrets{}, err
	}
	authenticationCertificate, authenticationKey, err := public(AuthenticationCertificateFile, AuthenticationKeyFile, installation.AuthenticationHostname)
	if err != nil {
		return application.Secrets{}, err
	}
	edgeCertificate, edgeKey, _, err := pair(EdgeCertificateFile, EdgeKeyFile)
	if err != nil {
		return application.Secrets{}, err
	}
	trustStore, err := read(TrustStoreFile)
	if err != nil {
		return application.Secrets{}, err
	}
	if !x509.NewCertPool().AppendCertsFromPEM([]byte(trustStore)) {
		return application.Secrets{}, fmt.Errorf("%s holds no certificate", TrustStoreFile)
	}
	return application.Secrets{
		ApplicationCertificate: applicationCertificate, ApplicationKey: applicationKey,
		AuthenticationCertificate: authenticationCertificate, AuthenticationKey: authenticationKey,
		EdgeCertificate: edgeCertificate, EdgeKey: edgeKey,
		TrustStore: trustStore,
	}, nil
}
