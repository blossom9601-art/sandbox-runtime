// SPDX-License-Identifier: Apache-2.0

// Package agent speaks to the same Linux user's Sandbox Runtime agent.
// Each request uses a separate Unix connection. There is no execution retry.
package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"syscall"
	"time"
)

var idRE = regexp.MustCompile("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
var errRE = regexp.MustCompile("^[A-Z_0-9]{2,64}$")
var unsafeEndpoint = errors.New("UNSAFE_ENDPOINT")
var invalid = errors.New("INVALID_RESPONSE")

type Error struct {
	Status int
	Code   string
}

func (e *Error) Error() string { return e.Code }

type Client struct{ socket string }
type Document map[string]any
type Input struct {
	Name   string `json:"name"`
	Base64 string `json:"base64"`
}
type Job struct {
	ID          string         `json:"requestId"`
	Program     string         `json:"program"`
	Language    string         `json:"language"`
	Profile     string         `json:"profile,omitempty"`
	ImageDigest string         `json:"imageDigest,omitempty"`
	Limits      map[string]int `json:"limits,omitempty"`
	Inputs      []Input        `json:"inputs,omitempty"`
}
type Result struct {
	Duplicate bool     `json:"duplicate"`
	Receipt   Document `json:"receipt"`
	Output    []byte   `json:"outputBase64,omitempty"`
}

func NewJob(lang, program string) (Job, error) {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return Job{}, e
	}
	b[6] = (b[6] & 15) | 64
	b[8] = (b[8] & 63) | 128
	return Job{ID: fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), Language: lang, Program: program}, nil
}
func check(path string) error {
	uid := os.Getuid()
	p, err := filepath.EvalSymlinks(path)
	if uid <= 0 || os.Geteuid() != uid || err != nil || !filepath.IsAbs(path) || p != path || len(p) > 103 || filepath.Base(p) != "agent-v1.sock" {
		return unsafeEndpoint
	}
	for file, mode := range map[string]os.FileMode{p: os.ModeSocket | 0600, filepath.Dir(p): os.ModeDir | 0700} {
		s, e := os.Lstat(file)
		if e != nil || s.Mode() != mode {
			return unsafeEndpoint
		}
		stat, ok := s.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != uint32(uid) {
			return unsafeEndpoint
		}
	}
	return nil
}
func New(socket string) (*Client, error) {
	if e := check(socket); e != nil {
		return nil, e
	}
	return &Client{socket}, nil
}
func (c *Client) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	if e := check(c.socket); e != nil {
		return nil, e
	}
	conn, e := (&net.Dialer{}).DialContext(ctx, "unix", c.socket)
	if e != nil {
		return nil, e
	}
	fd, e := conn.(*net.UnixConn).SyscallConn()
	var cred *syscall.Ucred
	if e == nil {
		e = fd.Control(func(fd uintptr) { cred, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) })
	}
	if e != nil || cred == nil || cred.Uid != uint32(os.Getuid()) {
		conn.Close()
		return nil, unsafeEndpoint
	}
	return conn, nil
}
func (c *Client) call(ctx context.Context, route string, body any, to any) error {
	t := &http.Transport{DialContext: c.dial, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 8192}
	defer t.CloseIdleConnections()
	httpc := http.Client{Transport: t, Timeout: 120 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var src io.Reader
	method := "GET"
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return errors.New("INVALID_REQUEST")
		}
		if len(b) > 2097152 {
			return errors.New("REQUEST_TOO_LARGE")
		}
		src = bytes.NewReader(b)
		method = "POST"
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost/v1/agent/"+route, src)
	if err != nil {
		return errors.New("INVALID_REQUEST")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := httpc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, unsafeEndpoint) {
			return unsafeEndpoint
		}
		return errors.New("TRANSPORT_ERROR")
	}
	defer res.Body.Close()
	const max = 8 << 20
	b, err := io.ReadAll(io.LimitReader(res.Body, max+1))
	if err != nil || len(b) > max || res.Header.Get("Content-Type") != "application/json" || len(b) == 0 || b[0] != '{' {
		return invalid
	}
	var header struct {
		Error   string
		Receipt json.RawMessage
	}
	if json.Unmarshal(b, &header) != nil {
		return invalid
	}
	s := res.StatusCode
	if s != 200 && s != 202 && !(route == "runs" && (s == 403 || s == 422 || s == 503) && len(header.Receipt) > 0) {
		if !errRE.MatchString(header.Error) {
			header.Error = "REQUEST_FAILED"
		}
		return &Error{s, header.Error}
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if d.Decode(to) != nil {
		return invalid
	}
	return nil
}
func (c *Client) Run(ctx context.Context, job Job) (Result, error) {
	if !idRE.MatchString(job.ID) {
		return Result{}, errors.New("INVALID_REQUEST_ID")
	}
	var r Result
	if e := c.call(ctx, "runs", job, &r); e != nil {
		return Result{}, e
	}
	if r.Receipt["schema"] != "sandbox.agent.receipt/v1" || r.Receipt["requestId"] != job.ID {
		return Result{}, invalid
	}
	return r, nil
}
func (c *Client) get(ctx context.Context, key string) (Document, error) {
	var d Document
	err := c.call(ctx, key, nil, &d)
	return d, err
}
func (c *Client) Identity(ctx context.Context) (Document, error) { return c.get(ctx, "identity") }
func (c *Client) Profiles(ctx context.Context) (Document, error) { return c.get(ctx, "profiles") }
func (c *Client) Plan(ctx context.Context, input Document) (Document, error) {
	var d Document
	err := c.call(ctx, "plan", input, &d)
	return d, err
}
func (c *Client) Receipt(ctx context.Context, id string) (Document, error) {
	if !idRE.MatchString(id) {
		return nil, errors.New("INVALID_REQUEST_ID")
	}
	return c.get(ctx, "receipts/"+id)
}
func (c *Client) page(ctx context.Context, operation string, n uint64) (Document, error) {
	if n > 9007199254740991 {
		return nil, errors.New("INVALID_CURSOR")
	}
	return c.get(ctx, operation+strconv.FormatUint(n, 10))
}
func (c *Client) Receipts(ctx context.Context, before uint64) (Document, error) {
	if before == 0 {
		return c.get(ctx, "receipts")
	}
	return c.page(ctx, "receipts?before=", before)
}
func (c *Client) Report(ctx context.Context, after uint64) (Document, error) {
	return c.page(ctx, "report?after=", after)
}
func (c *Client) Audit(ctx context.Context, after uint64) (Document, error) {
	return c.page(ctx, "audit?after=", after)
}
