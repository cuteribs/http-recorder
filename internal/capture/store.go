package capture

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/elazarl/goproxy"
)

const (
	harVersion        = "1.2"
	harCreatorName    = "http-recorder"
	harCreatorVersion = "1.0.32"
)

type Exchange struct {
	Session     int64
	StartedAt   time.Time
	CompletedAt time.Time

	ClientAddr string
	Method     string
	URL        string
	Host       string
	IsTLS      bool

	RequestProto  string
	RequestHeader http.Header
	RequestBody   []byte

	ResponseProto  string
	ResponseStatus string
	ResponseCode   int
	ResponseHeader http.Header
	ResponseBody   []byte

	Err error
}

type Store struct {
	path   string
	logger *log.Logger
	mu     sync.Mutex
}

type archive struct {
	Log harLog `json:"log"`
}

type harLog struct {
	Version string     `json:"version"`
	Creator harCreator `json:"creator"`
	Entries []harEntry `json:"entries"`
}

type harCreator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type harEntry struct {
	StartedDateTime time.Time   `json:"startedDateTime"`
	Time            float64     `json:"time"`
	Request         harRequest  `json:"request"`
	Response        harResponse `json:"response"`
	Cache           harCache    `json:"cache"`
	Timings         harTimings  `json:"timings"`
	ClientAddr      string      `json:"_clientAddr,omitempty"`
	Session         int64       `json:"_session"`
	TLSIntercepted  bool        `json:"_tlsIntercepted"`
	Comment         string      `json:"comment,omitempty"`
}

type harCache struct{}

type harTimings struct {
	Blocked float64 `json:"blocked"`
	DNS     float64 `json:"dns"`
	Connect float64 `json:"connect"`
	Send    float64 `json:"send"`
	Wait    float64 `json:"wait"`
	Receive float64 `json:"receive"`
	SSL     float64 `json:"ssl"`
}

type harRequest struct {
	Method      string         `json:"method"`
	URL         string         `json:"url"`
	HTTPVersion string         `json:"httpVersion"`
	Cookies     []harCookie    `json:"cookies"`
	Headers     []harNameValue `json:"headers"`
	QueryString []harNameValue `json:"queryString"`
	PostData    *harPostData   `json:"postData,omitempty"`
	HeadersSize int            `json:"headersSize"`
	BodySize    int            `json:"bodySize"`
}

type harResponse struct {
	Status      int            `json:"status"`
	StatusText  string         `json:"statusText"`
	HTTPVersion string         `json:"httpVersion"`
	Cookies     []harCookie    `json:"cookies"`
	Headers     []harNameValue `json:"headers"`
	Content     harContent     `json:"content"`
	RedirectURL string         `json:"redirectURL"`
	HeadersSize int            `json:"headersSize"`
	BodySize    int            `json:"bodySize"`
}

type harCookie struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harNameValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harPostData struct {
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
	Comment  string `json:"comment,omitempty"`
}

type harContent struct {
	Size        int    `json:"size"`
	Compression int    `json:"compression,omitempty"`
	MimeType    string `json:"mimeType"`
	Text        string `json:"text,omitempty"`
	Encoding    string `json:"encoding,omitempty"`
	Comment     string `json:"comment,omitempty"`
}

type bodyPayload struct {
	MIMEType    string
	Text        string
	Encoding    string
	Size        int
	Compression int
	Comment     string
}

func NewStore(path string, logger *log.Logger) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	return &Store{path: path, logger: logger}, nil
}

func NewExchange(req *http.Request, ctx *goproxy.ProxyCtx) (*Exchange, error) {
	if req == nil {
		return nil, errors.New("request is nil")
	}

	body, err := readAndResetRequestBody(req)
	if err != nil {
		return nil, err
	}
	headers := req.Header.Clone()
	if host := firstNonEmpty(req.Host, req.URL.Host); host != "" {
		headers.Set("Host", host)
	}

	return &Exchange{
		Session:       ctx.Session,
		StartedAt:     time.Now().UTC(),
		ClientAddr:    req.RemoteAddr,
		Method:        req.Method,
		URL:           fullURL(req),
		Host:          firstNonEmpty(req.Host, req.URL.Host),
		IsTLS:         req.URL.Scheme == "https" || req.TLS != nil,
		RequestProto:  req.Proto,
		RequestHeader: headers,
		RequestBody:   body,
	}, nil
}

func (e *Exchange) AttachResponse(resp *http.Response, err error) error {
	e.CompletedAt = time.Now().UTC()
	e.Err = err

	if resp == nil {
		return nil
	}

	body, readErr := readAndResetResponseBody(resp)
	if readErr != nil {
		return readErr
	}

	e.ResponseProto = resp.Proto
	e.ResponseStatus = resp.Status
	e.ResponseCode = resp.StatusCode
	e.ResponseHeader = resp.Header.Clone()
	e.ResponseBody = body
	return nil
}

func (s *Store) Save(exchange *Exchange) error {
	if exchange == nil {
		return errors.New("exchange is nil")
	}

	if exchange.CompletedAt.IsZero() {
		exchange.CompletedAt = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	doc, err := s.load()
	if err != nil {
		return err
	}

	doc.Log.Entries = append(doc.Log.Entries, newEntry(exchange))

	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}

	tempPath := s.path + ".tmp"
	if err := os.WriteFile(tempPath, append(data, '\n'), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tempPath, s.path); err != nil {
		return err
	}

	if s.logger != nil {
		s.logger.Printf("captured session %d -> %s", exchange.Session, s.path)
	}
	return nil
}

func (s *Store) load() (*archive, error) {
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return defaultArchive(), nil
	}
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return defaultArchive(), nil
	}

	var doc archive
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if doc.Log.Version == "" {
		doc.Log.Version = harVersion
	}
	if doc.Log.Creator.Name == "" {
		doc.Log.Creator = harCreator{Name: harCreatorName, Version: harCreatorVersion}
	}
	return &doc, nil
}

func defaultArchive() *archive {
	return &archive{
		Log: harLog{
			Version: harVersion,
			Creator: harCreator{Name: harCreatorName, Version: harCreatorVersion},
			Entries: make([]harEntry, 0),
		},
	}
}

func newEntry(exchange *Exchange) harEntry {
	duration := exchange.CompletedAt.Sub(exchange.StartedAt)
	if duration < 0 {
		duration = 0
	}

	entry := harEntry{
		StartedDateTime: exchange.StartedAt,
		Time:            duration.Seconds() * 1000,
		Request:         newHARRequest(exchange),
		Response:        newHARResponse(exchange),
		Cache:           harCache{},
		Timings: harTimings{
			Blocked: -1,
			DNS:     -1,
			Connect: -1,
			Send:    -1,
			Wait:    duration.Seconds() * 1000,
			Receive: -1,
			SSL:     -1,
		},
		ClientAddr:     exchange.ClientAddr,
		Session:        exchange.Session,
		TLSIntercepted: exchange.IsTLS,
	}
	if exchange.Err != nil {
		entry.Comment = exchange.Err.Error()
	}
	return entry
}

func newHARRequest(exchange *Exchange) harRequest {
	payload := buildPayload(exchange.RequestBody, exchange.RequestHeader)

	var postData *harPostData
	if len(exchange.RequestBody) > 0 {
		postData = &harPostData{
			MimeType: payload.MIMEType,
			Text:     payload.Text,
			Comment:  payload.Comment,
		}
	}

	return harRequest{
		Method:      exchange.Method,
		URL:         exchange.URL,
		HTTPVersion: exchange.RequestProto,
		Cookies:     []harCookie{},
		Headers:     toHARHeaders(exchange.RequestHeader),
		QueryString: toHARQuery(exchange.URL),
		PostData:    postData,
		HeadersSize: -1,
		BodySize:    len(exchange.RequestBody),
	}
}

func newHARResponse(exchange *Exchange) harResponse {
	content := harContent{
		Size:     0,
		MimeType: detectType("", exchange.ResponseBody),
	}

	if exchange.ResponseHeader != nil || len(exchange.ResponseBody) > 0 {
		payload := buildPayload(exchange.ResponseBody, exchange.ResponseHeader)
		content = harContent{
			Size:        payload.Size,
			Compression: payload.Compression,
			MimeType:    payload.MIMEType,
			Text:        payload.Text,
			Encoding:    payload.Encoding,
			Comment:     payload.Comment,
		}
	}

	statusText := strings.TrimSpace(http.StatusText(exchange.ResponseCode))
	if statusText == "" {
		statusText = strings.TrimSpace(exchange.ResponseStatus)
	}
	if exchange.ResponseCode != 0 {
		statusText = strings.TrimSpace(strings.TrimPrefix(statusText, fmt.Sprintf("%d", exchange.ResponseCode)))
	}

	return harResponse{
		Status:      exchange.ResponseCode,
		StatusText:  strings.TrimSpace(statusText),
		HTTPVersion: exchange.ResponseProto,
		Cookies:     []harCookie{},
		Headers:     toHARHeaders(exchange.ResponseHeader),
		Content:     content,
		RedirectURL: firstHeaderValue(exchange.ResponseHeader, "Location"),
		HeadersSize: -1,
		BodySize:    len(exchange.ResponseBody),
	}
}

func buildPayload(body []byte, headers http.Header) bodyPayload {
	contentType := detectType(firstHeaderValue(headers, "Content-Type"), body)
	if len(body) == 0 {
		return bodyPayload{MIMEType: contentType}
	}

	decodedBody, note := decodeBody(body, firstHeaderValue(headers, "Content-Encoding"))
	payload := bodyPayload{
		MIMEType: contentType,
		Size:     len(decodedBody),
		Comment:  note,
	}

	if pretty, ok := prettyStructuredBody(decodedBody, contentType); ok {
		payload.Text = pretty
		payload.Compression = compressionDelta(body, decodedBody)
		return payload
	}

	if isTextLike(contentType, decodedBody) {
		payload.Text = string(decodedBody)
		payload.Compression = compressionDelta(body, decodedBody)
		return payload
	}

	payload.Text = base64.StdEncoding.EncodeToString(decodedBody)
	payload.Encoding = "base64"
	payload.Comment = joinComment(note, "binary payload encoded as base64")
	payload.Compression = compressionDelta(body, decodedBody)
	return payload
}

func toHARHeaders(headers http.Header) []harNameValue {
	if headers == nil {
		return []harNameValue{}
	}

	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	values := make([]harNameValue, 0, len(keys))
	for _, key := range keys {
		for _, value := range headers.Values(key) {
			values = append(values, harNameValue{Name: key, Value: value})
		}
	}
	return values
}

func toHARQuery(rawURL string) []harNameValue {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.RawQuery == "" {
		return []harNameValue{}
	}

	values, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return []harNameValue{}
	}

	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	query := make([]harNameValue, 0, len(keys))
	for _, key := range keys {
		for _, value := range values[key] {
			query = append(query, harNameValue{Name: key, Value: value})
		}
	}
	return query
}

func prettyStructuredBody(body []byte, contentType string) (string, bool) {
	mediaType := normalizedContentType(contentType)
	if strings.HasSuffix(mediaType, "+json") || mediaType == "application/json" || mediaType == "application/problem+json" {
		var out bytes.Buffer
		if err := json.Indent(&out, body, "", "  "); err == nil {
			return out.String(), true
		}
	}
	return "", false
}

func isTextLike(contentType string, body []byte) bool {
	mediaType := normalizedContentType(contentType)
	if strings.HasPrefix(mediaType, "text/") {
		return true
	}
	if strings.HasSuffix(mediaType, "+xml") || strings.HasSuffix(mediaType, "+json") {
		return true
	}
	switch mediaType {
	case "application/json", "application/xml", "application/javascript", "application/x-www-form-urlencoded":
		return true
	}
	return utf8.Valid(body)
}

func normalizedContentType(contentType string) string {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(contentType))
	}
	return strings.ToLower(mediaType)
}

func decodeBody(body []byte, contentEncoding string) ([]byte, string) {
	switch strings.ToLower(strings.TrimSpace(contentEncoding)) {
	case "", "identity":
		return body, ""
	case "gzip":
		reader, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return body, "content-encoding: gzip (decode failed)"
		}
		defer reader.Close()
		decoded, err := io.ReadAll(reader)
		if err != nil {
			return body, "content-encoding: gzip (decode failed)"
		}
		return decoded, "content-encoding: gzip (decoded for HAR)"
	case "deflate":
		reader, err := zlib.NewReader(bytes.NewReader(body))
		if err != nil {
			return body, "content-encoding: deflate (decode failed)"
		}
		defer reader.Close()
		decoded, err := io.ReadAll(reader)
		if err != nil {
			return body, "content-encoding: deflate (decode failed)"
		}
		return decoded, "content-encoding: deflate (decoded for HAR)"
	default:
		return body, "content-encoding: " + contentEncoding + " (not decoded)"
	}
}

func fullURL(req *http.Request) string {
	if req == nil || req.URL == nil {
		return ""
	}
	u := *req.URL
	if u.Scheme == "" {
		if req.TLS != nil {
			u.Scheme = "https"
		} else {
			u.Scheme = "http"
		}
	}
	if u.Host == "" {
		u.Host = req.Host
	}
	return u.String()
}

func readAndResetRequestBody(req *http.Request) ([]byte, error) {
	if req == nil || req.Body == nil {
		return nil, nil
	}

	data, err := io.ReadAll(req.Body)
	if closeErr := req.Body.Close(); err == nil && closeErr != nil {
		err = closeErr
	}
	if err != nil {
		return nil, err
	}
	req.Body = io.NopCloser(bytes.NewReader(data))
	return data, nil
}

func readAndResetResponseBody(resp *http.Response) ([]byte, error) {
	if resp == nil || resp.Body == nil {
		return nil, nil
	}

	data, err := io.ReadAll(resp.Body)
	if closeErr := resp.Body.Close(); err == nil && closeErr != nil {
		err = closeErr
	}
	if err != nil {
		return nil, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	return data, nil
}

func detectType(contentType string, body []byte) string {
	if contentType != "" {
		return contentType
	}
	if len(body) == 0 {
		return "application/octet-stream"
	}
	return http.DetectContentType(body)
}

func firstHeaderValue(headers http.Header, key string) string {
	if headers == nil {
		return ""
	}
	return headers.Get(key)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func compressionDelta(rawBody, decodedBody []byte) int {
	if len(rawBody) == 0 || len(decodedBody) <= len(rawBody) {
		return 0
	}
	return len(decodedBody) - len(rawBody)
}

func joinComment(parts ...string) string {
	kept := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			kept = append(kept, part)
		}
	}
	return strings.Join(kept, "; ")
}
