package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: quic-go-client <address> <certificate>")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(addr, certPath string) error {
	pem, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return fmt.Errorf("no certificate in %s", certPath)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, addr, &tls.Config{
		RootCAs:    roots,
		NextProtos: []string{http3.NextProtoH3},
	}, nil)
	if err != nil {
		return fmt.Errorf("dial HTTP/3: %w", err)
	}
	defer conn.CloseWithError(0, "")

	// Use the same QUIC connection for every request, with no pool or redial.
	transport := &http3.Transport{}
	client := transport.NewClientConn(conn)
	check := func(method, path, payload string, status int, body string) error {
		return checkResponse(ctx, client, method, "https://"+addr+path, payload, status, body)
	}
	if err := check(http.MethodGet, "/healthz", "", http.StatusOK, "ok\n"); err != nil {
		return fmt.Errorf("GET: %w", err)
	}
	fmt.Println("GET passed")
	if err := check(http.MethodHead, "/healthz", "", http.StatusOK, ""); err != nil {
		return fmt.Errorf("HEAD: %w", err)
	}
	fmt.Println("HEAD passed")
	if err := check(http.MethodPost, "/v1/set", "interop=quic-go", http.StatusNoContent, ""); err != nil {
		return fmt.Errorf("POST: %w", err)
	}
	if err := check(http.MethodGet, "/v1/get?key=interop", "", http.StatusOK, "quic-go"); err != nil {
		return fmt.Errorf("GET after POST: %w", err)
	}
	fmt.Println("POST and read-back passed")

	// The fixture's quic-go version writes the request body in 8 KiB chunks.
	// The runner checks the received DATA frame count in the server log.
	var payload strings.Builder
	for i := 0; i < 4096; i++ {
		fmt.Fprintf(&payload, "%05d\n", i)
	}
	if err := check(http.MethodPost, "/echo", payload.String(), http.StatusOK, payload.String()); err != nil {
		return fmt.Errorf("POST and 24 KiB echo: %w", err)
	}
	fmt.Println("POST and 24 KiB echo passed (byte comparison)")

	// Exceed the server's initial request stream limit using sequential requests.
	for i := 1; i <= 100; i++ {
		if err := check(http.MethodGet, "/healthz", "", http.StatusOK, "ok\n"); err != nil {
			return fmt.Errorf("repeated GET %d: %w", i, err)
		}
	}
	fmt.Println("100 repeated GETs on one connection passed")
	return nil
}

func checkResponse(ctx context.Context, client *http3.ClientConn, method, url, payload string, wantStatus int, wantBody string) error {
	req, err := http.NewRequestWithContext(ctx, method, url, strings.NewReader(payload))
	if err != nil {
		return err
	}
	resp, err := client.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(wantBody)+1)))
	if err != nil {
		return err
	}
	if resp.ProtoMajor != 3 || resp.StatusCode != wantStatus {
		return fmt.Errorf("got %s status %d, want HTTP/3 status %d", resp.Proto, resp.StatusCode, wantStatus)
	}
	if string(body) != wantBody {
		return fmt.Errorf("response body differs (read %d bytes, expected %d)", len(body), len(wantBody))
	}
	return nil
}
