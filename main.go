package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"

	"github.com/elazarl/goproxy"

	"http-recorder/internal/capture"
	"http-recorder/internal/certs"
	appconfig "http-recorder/internal/config"
	"http-recorder/internal/proxylog"
	"http-recorder/internal/whitelist"
)

func main() {
	cfg, err := appconfig.Load(os.Args[1:])
	if err != nil {
		log.Fatalf("load configuration: %v", err)
	}

	logger := log.New(os.Stdout, "", log.LstdFlags|log.LUTC)
	matcher, err := whitelist.NewMatcher(cfg.Whitelist)
	if err != nil {
		logger.Fatalf("load whitelist: %v", err)
	}

	ca, created, err := certs.LoadOrCreateCA(cfg.CACertPath, cfg.CAKeyPath)
	if err != nil {
		logger.Fatalf("load MITM CA: %v", err)
	}
	if created {
		logger.Printf("generated MITM CA certificate at %s", cfg.CACertPath)
	}

	store, err := capture.NewStore(cfg.HARPath, logger)
	if err != nil {
		logger.Fatalf("create HAR store: %v", err)
	}

	proxy := buildProxy(cfg, ca, store, matcher, logger)
	if cfg.ConfigPath != "" {
		logger.Printf("loaded config from %s", cfg.ConfigPath)
	}
	logger.Printf("proxy listening on %s", cfg.ListenAddr)
	logger.Printf("HAR captures will be written to %s", cfg.HARPath)
	logger.Printf("whitelist patterns: %v", cfg.Whitelist)
	logger.Printf("trust %s in your client to inspect HTTPS traffic", cfg.CACertPath)

	if err := http.ListenAndServe(cfg.ListenAddr, proxy); err != nil {
		logger.Fatalf("serve proxy: %v", err)
	}
}

func buildProxy(cfg appconfig.Settings, ca *tls.Certificate, store *capture.Store, matcher *whitelist.Matcher, logger *log.Logger) *goproxy.ProxyHttpServer {
	proxy := goproxy.NewProxyHttpServer()
	proxy.Verbose = cfg.VerboseProxyLogging
	proxy.Logger = proxylog.New(logger, cfg.VerboseProxyLogging)
	proxy.KeepAcceptEncoding = true
	proxy.AllowHTTP2 = true
	proxy.Tr = &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: cfg.AllowInsecureUpstream,
		},
		ForceAttemptHTTP2: true,
	}

	mitmAction := &goproxy.ConnectAction{
		Action:    goproxy.ConnectMitm,
		TLSConfig: goproxy.TLSConfigFromCA(ca),
	}

	proxy.OnRequest().HandleConnect(goproxy.FuncHttpsHandler(func(host string, ctx *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
		if matcher.MatchHost(host) {
			return mitmAction, host
		}
		return goproxy.OkConnect, host
	}))

	proxy.OnRequest().DoFunc(func(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		if !matcher.MatchRequest(req) {
			return req, nil
		}

		exchange, err := capture.NewExchange(req, ctx)
		if err != nil {
			ctx.Warnf("capture request: %v", err)
			return req, nil
		}
		ctx.UserData = exchange
		return req, nil
	})

	proxy.OnResponse().DoFunc(func(resp *http.Response, ctx *goproxy.ProxyCtx) *http.Response {
		exchange, _ := ctx.UserData.(*capture.Exchange)
		if exchange == nil {
			return resp
		}

		if err := exchange.AttachResponse(resp, ctx.Error); err != nil {
			ctx.Warnf("capture response: %v", err)
			return resp
		}
		if err := store.Save(exchange); err != nil {
			ctx.Warnf("save HAR: %v", err)
			logger.Printf("save HAR for session %d: %v", ctx.Session, err)
		}
		return resp
	})

	proxy.ConnectionErrHandler = func(w io.Writer, ctx *goproxy.ProxyCtx, err error) {
		exchange, _ := ctx.UserData.(*capture.Exchange)
		if exchange == nil && ctx.Req != nil && matcher.MatchRequest(ctx.Req) {
			var createErr error
			exchange, createErr = capture.NewExchange(ctx.Req, ctx)
			if createErr != nil {
				logger.Printf("capture failed session %d: %v", ctx.Session, createErr)
			}
		}
		if exchange != nil {
			if attachErr := exchange.AttachResponse(nil, err); attachErr != nil {
				logger.Printf("capture failed session %d: %v", ctx.Session, attachErr)
			} else if saveErr := store.Save(exchange); saveErr != nil {
				logger.Printf("save HAR failed session %d: %v", ctx.Session, saveErr)
			}
		}
		http.Error(responseWriter{Writer: w}, fmt.Sprintf("proxy connection error: %v", err), http.StatusBadGateway)
	}

	return proxy
}

type responseWriter struct {
	Writer io.Writer
}

func (w responseWriter) Header() http.Header {
	return http.Header{}
}

func (w responseWriter) Write(b []byte) (int, error) {
	return w.Writer.Write(b)
}

func (w responseWriter) WriteHeader(statusCode int) {
	_, _ = fmt.Fprintf(w.Writer, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n", statusCode, http.StatusText(statusCode))
}
