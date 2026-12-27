// Package cscclient implements a client for the Cloud Signature Consortium
// (CSC) API v2.0, as exposed by the Fikua Digital Signature Service
// (fikua-dss). It fetches an OAuth2 client_credentials access token, then
// authorizes and signs with a single CSC credential — matching a Fikua Lab
// service's use as one tenant of a multi-tenant CSC signing service.
//
// Originally duplicated near-identically across fikua-lab-issuer and
// fikua-lab-idp (~200 lines each) on the grounds that CSC v2.0 is a frozen
// third-party HTTP contract and cross-repo version pinning wasn't worth it
// for two consumers. Extracted here once a third consumer
// (fikua-lab-wallet-attestations) appeared, per that original decision's
// own stated condition.
package cscclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Config holds everything needed to authenticate as one CSC tenant against
// a Fikua DSS instance.
type Config struct {
	// BaseURL is the DSS's base URL, e.g. "https://dss.fikua.com".
	BaseURL string
	// ClientID/ClientSecret authenticate at POST /oauth2/token
	// (client_credentials grant, HTTP Basic auth).
	ClientID     string
	ClientSecret string
	// CredentialID/CredentialPassword identify and authorize this tenant's
	// signing credential at POST /csc/v2/credentials/authorize.
	CredentialID       string
	CredentialPassword string
	// HTTPClient makes the calls; nil means a client with a 15 s timeout.
	// A service passes one that traces its calls.
	HTTPClient *http.Client
	// RetryFor is how long an operation is tried again while the DSS does not
	// answer, for example because it restarts; 0 means 20 s.
	RetryFor time.Duration
}

// Client is a CSC v2.0 client scoped to a single tenant/credential.
type Client struct {
	cfg  Config
	http *http.Client

	mu          sync.Mutex
	accessToken string
	expiresAt   time.Time
}

// New builds a Client for cfg. It performs no network calls until a method
// is called.
func New(cfg Config) *Client {
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	if cfg.RetryFor == 0 {
		cfg.RetryFor = 20 * time.Second
	}
	return &Client{cfg: cfg, http: httpClient}
}

// token returns a cached access token, fetching a new one if missing or
// close to expiry. Not safe for concurrent use by itself — callers hold mu.
func (c *Client) token(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.accessToken != "" && time.Now().Before(c.expiresAt) {
		return c.accessToken, nil
	}

	form := url.Values{"grant_type": {"client_credentials"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.BaseURL+"/oauth2/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(c.cfg.ClientID, c.cfg.ClientSecret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := c.do(req, &out); err != nil {
		return "", fmt.Errorf("cscclient: fetching access token: %w", err)
	}

	c.accessToken = out.AccessToken
	// Refresh a bit early so a token never expires mid-request.
	c.expiresAt = time.Now().Add(time.Duration(out.ExpiresIn)*time.Second - 30*time.Second)
	return c.accessToken, nil
}

// CertificateInfo is the leaf-first certificate chain and public-key
// metadata for this tenant's credential, as reported by
// /csc/v2/credentials/info.
type CertificateInfo struct {
	KeyAlgorithmOIDs []string
	// ChainDER is the leaf-first certificate chain, DER-encoded (decoded
	// from the CSC response's base64 certificates).
	ChainDER [][]byte
}

// CredentialInfo fetches this tenant's certificate chain and key metadata.
func (c *Client) CredentialInfo(ctx context.Context) (CertificateInfo, error) {
	return retry(ctx, c.cfg.RetryFor, c.credentialInfo)
}

func (c *Client) credentialInfo(ctx context.Context) (CertificateInfo, error) {
	token, err := c.token(ctx)
	if err != nil {
		return CertificateInfo{}, err
	}

	reqBody, err := json.Marshal(map[string]string{"credentialID": c.cfg.CredentialID})
	if err != nil {
		return CertificateInfo{}, err
	}
	req, err := c.newAuthedRequest(ctx, token, "/csc/v2/credentials/info", reqBody)
	if err != nil {
		return CertificateInfo{}, err
	}

	var out struct {
		Key struct {
			Algo []string `json:"algo"`
		} `json:"key"`
		Cert struct {
			Certificates []string `json:"certificates"`
		} `json:"cert"`
	}
	if err := c.do(req, &out); err != nil {
		return CertificateInfo{}, fmt.Errorf("cscclient: fetching credential info: %w", err)
	}

	chain := make([][]byte, 0, len(out.Cert.Certificates))
	for _, b64 := range out.Cert.Certificates {
		der, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return CertificateInfo{}, fmt.Errorf("cscclient: decoding certificate: %w", err)
		}
		chain = append(chain, der)
	}
	return CertificateInfo{KeyAlgorithmOIDs: out.Key.Algo, ChainDER: chain}, nil
}

// authorize fetches a single-use SAD (Signature Activation Data) for one
// signing operation.
func (c *Client) authorize(ctx context.Context, token string) (string, error) {
	reqBody, err := json.Marshal(map[string]any{
		"credentialID":  c.cfg.CredentialID,
		"numSignatures": 1,
		"authData": []map[string]string{
			{"id": "password", "value": c.cfg.CredentialPassword},
		},
	})
	if err != nil {
		return "", err
	}
	req, err := c.newAuthedRequest(ctx, token, "/csc/v2/credentials/authorize", reqBody)
	if err != nil {
		return "", err
	}

	var out struct {
		SAD string `json:"SAD"`
	}
	if err := c.do(req, &out); err != nil {
		return "", fmt.Errorf("cscclient: authorizing credential: %w", err)
	}
	return out.SAD, nil
}

// SignHash authorizes and signs a single pre-computed hash, returning the
// raw signature bytes. hashAlgorithmOID identifies the digest algorithm
// used to compute hash (e.g. "2.16.840.1.101.3.4.2.1" for SHA-256).
func (c *Client) SignHash(ctx context.Context, hash []byte, hashAlgorithmOID string) ([]byte, error) {
	return retry(ctx, c.cfg.RetryFor, func(ctx context.Context) ([]byte, error) {
		return c.signHash(ctx, hash, hashAlgorithmOID)
	})
}

func (c *Client) signHash(ctx context.Context, hash []byte, hashAlgorithmOID string) ([]byte, error) {
	token, err := c.token(ctx)
	if err != nil {
		return nil, err
	}
	sad, err := c.authorize(ctx, token)
	if err != nil {
		return nil, err
	}

	// CSC v2.1 signatures/signHash: hashes are Base64, signAlgo is
	// required. Fikua Sign signs ES256 only and refuses a request without
	// signAlgo (400).
	reqBody, err := json.Marshal(map[string]any{
		"credentialID":     c.cfg.CredentialID,
		"SAD":              sad,
		"hashes":           []string{base64.StdEncoding.EncodeToString(hash)},
		"hashAlgorithmOID": hashAlgorithmOID,
		"signAlgo":         es256OID,
	})
	if err != nil {
		return nil, err
	}
	req, err := c.newAuthedRequest(ctx, token, "/csc/v2/signatures/signHash", reqBody)
	if err != nil {
		return nil, err
	}

	var out struct {
		Signatures []string `json:"signatures"`
	}
	if err := c.do(req, &out); err != nil {
		return nil, fmt.Errorf("cscclient: signing hash: %w", err)
	}
	if len(out.Signatures) != 1 {
		return nil, fmt.Errorf("cscclient: expected 1 signature, got %d", len(out.Signatures))
	}
	return decodeBase64(out.Signatures[0])
}

// decodeBase64 reads a signature value: Base64, as CSC specifies, or
// base64url, which some servers send.
func decodeBase64(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// Signature formats of SignDoc (CSC v2 signature_format). The DSS builds the
// AdES signature at conformance level baseline B.
const (
	// FormatJAdES: compact JAdES, enveloping; the result is the compact JWS.
	FormatJAdES = "J"
	// FormatXAdES: enveloped XAdES; the result is the signed XML document.
	FormatXAdES = "X"
	// FormatCAdES: detached CAdES; the result is the CMS signature.
	FormatCAdES = "C"
)

// es256OID is the CSC signAlgo of ECDSA with SHA-256 (ES256).
const es256OID = "1.2.840.10045.4.3.2"

// SignDoc authorizes and asks the DSS to build an AdES signature of document
// (CSC v2 signatures/signDoc, documents mode, conformance level AdES-B-B).
// For FormatJAdES and FormatXAdES it returns the document with its signature;
// for FormatCAdES it returns the detached signature.
func (c *Client) SignDoc(ctx context.Context, document []byte, signatureFormat string) ([]byte, error) {
	switch signatureFormat {
	case FormatJAdES, FormatXAdES, FormatCAdES:
	default:
		return nil, fmt.Errorf("cscclient: unsupported signature format %q", signatureFormat)
	}
	return retry(ctx, c.cfg.RetryFor, func(ctx context.Context) ([]byte, error) {
		return c.signDoc(ctx, document, signatureFormat)
	})
}

func (c *Client) signDoc(ctx context.Context, document []byte, signatureFormat string) ([]byte, error) {
	token, err := c.token(ctx)
	if err != nil {
		return nil, err
	}
	sad, err := c.authorize(ctx, token)
	if err != nil {
		return nil, err
	}

	reqBody, err := json.Marshal(map[string]any{
		"credentialID": c.cfg.CredentialID,
		"SAD":          sad,
		"documents": []map[string]string{{
			"document":          base64.StdEncoding.EncodeToString(document),
			"signature_format":  signatureFormat,
			"conformance_level": "AdES-B-B",
			"signAlgo":          es256OID,
		}},
	})
	if err != nil {
		return nil, err
	}
	req, err := c.newAuthedRequest(ctx, token, "/csc/v2/signatures/signDoc", reqBody)
	if err != nil {
		return nil, err
	}

	var out struct {
		DocumentWithSignature []string `json:"DocumentWithSignature"`
		SignatureObject       []string `json:"SignatureObject"`
	}
	if err := c.do(req, &out); err != nil {
		return nil, fmt.Errorf("cscclient: signing document: %w", err)
	}
	results := out.DocumentWithSignature
	if signatureFormat == FormatCAdES {
		results = out.SignatureObject
	}
	if len(results) != 1 {
		return nil, fmt.Errorf("cscclient: expected 1 signed result, got %d", len(results))
	}
	return base64.StdEncoding.DecodeString(results[0])
}

func (c *Client) newAuthedRequest(ctx context.Context, token, path string, body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.BaseURL+path, strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	return req, nil
}

func (c *Client) do(req *http.Request, out any) error {
	resp, err := c.http.Do(req)
	if err != nil {
		return &unavailableError{err}
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return &unavailableError{fmt.Errorf("%s %s: status %d", req.Method, req.URL.Path, resp.StatusCode)}
	default:
		// The CSC error body ({"error", "error_description"}) says why. It
		// carries no secret: the request's credentials are not echoed.
		var cscErr struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&cscErr)
		if resp.StatusCode == http.StatusNotFound && cscErr.Error == "" {
			// Not from the DSS: the proxy has no route while the DSS starts.
			return &unavailableError{fmt.Errorf("%s %s: status 404 without a CSC error", req.Method, req.URL.Path)}
		}
		if cscErr.Error != "" {
			return fmt.Errorf("%s %s: status %d: %s: %s", req.Method, req.URL.Path, resp.StatusCode, cscErr.Error, cscErr.Description)
		}
		return fmt.Errorf("%s %s: unexpected status %d", req.Method, req.URL.Path, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
