package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

// Configuration
const (
	ConfigFile   = "config.json"
	ProxyTimeout = 15 * time.Second // Proxy timeout
	LogDir       = "logs"           // Folder where logs will be stored
	LogPrefix    = "proxy"          // Filename prefix
)

var (
	config        Config
	listenAddr    string
	proxyAuth     bool
	proxyUsername string
	proxyPassword string
	socksEnable   bool
	socksAuth     bool
	socksAddr     string
	socksUser     string
	socksPass     string
)

type Config struct {
	ListenAddr string      `json:"listen"`
	Proxy      ProxyConfig `json:"proxy"`
	Socks      SocksConfig `json:"socks"`
}

type ProxyConfig struct {
	ProxyAuth     bool   `json:"auth"`
	ProxyUsername string `json:"username"`
	ProxyPassword string `json:"password"`
}

type SocksConfig struct {
	SocksEnable bool   `json:"enable"`
	SocksAuth   bool   `json:"auth"`
	SocksAddr   string `json:"addr"`
	SocksUser   string `json:"username"`
	SocksPass   string `json:"password"`
}

// DailyFileWriter automatically creates and switches log files based on the calendar date.
type DailyFileWriter struct {
	mu          sync.Mutex
	logDir      string
	logPrefix   string
	currentDate string
	file        *os.File
}

func NewDailyFileWriter(dir, prefix string) (*DailyFileWriter, error) {
	// Create the logs directory if it doesn't exist
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}
	return &DailyFileWriter{
		logDir:    dir,
		logPrefix: prefix,
	}, nil
}

// Write implements io.Writer and handles the daily rollover logic dynamically.
func (d *DailyFileWriter) Write(p []byte) (n int, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	// Get the current date in YYYY-MM-DD format
	now := time.Now().Format("2006-01-02")

	// If the day has changed (or this is the first write), open a new file
	if now != d.currentDate {
		if d.file != nil {
			d.file.Close()
		}

		logPath := filepath.Join(d.logDir, d.logPrefix+"-"+now+".log")
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err != nil {
			return 0, err
		}

		d.file = f
		d.currentDate = now
	}

	// Also echo to standard out so you can still see it in the terminal during development
	os.Stdout.Write(p)

	return d.file.Write(p)
}

type ProxyServer struct {
	logger *slog.Logger
	client *http.Client
}

func loadConfig() {
	listenAddr = config.ListenAddr

	proxy := config.Proxy
	proxyAuth = proxy.ProxyAuth
	proxyUsername = proxy.ProxyUsername
	proxyPassword = proxy.ProxyPassword

	socks := config.Socks
	socksEnable = socks.SocksEnable
	socksAuth = socks.SocksAuth
	socksAddr = socks.SocksAddr
	socksUser = socks.SocksUser
	socksPass = socks.SocksPass

}

func main() {
	// 1. Initialize our custom daily file writer
	logWriter, err := NewDailyFileWriter(LogDir, LogPrefix)
	if err != nil {
		panic("Failed to initialize log writer: " + err.Error())
	}

	// 2. Setup JSON Logger using our rolling file writer
	logger := slog.New(slog.NewJSONHandler(logWriter, nil))
	slog.SetDefault(logger)

	// read and load config file
	data, err := os.ReadFile(ConfigFile)
	if err != nil {
		fmt.Println("Load config file failed:", err)
		return
	}

	err = json.Unmarshal(data, &config)
	if err != nil {
		fmt.Println("Parse config file failed:", err)
		return
	}

	loadConfig()

	// 3. Setup HTTP Client with Timeout Control for outbound proxy requests
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   ProxyTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second, // Max time between keep-alive requests
		TLSHandshakeTimeout:   10 * time.Second, // Max time TLS handshake
		ExpectContinueTimeout: 1 * time.Second,
	}

	proxyHandler := &ProxyServer{
		logger: logger,
		client: &http.Client{
			Transport: transport,
			// Disable redirect following; the client should handle them
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}

	// 4. Setup HTTP Server with Timeout Control
	server := &http.Server{
		Addr:         listenAddr,
		Handler:      proxyHandler,
		ReadTimeout:  10 * time.Second, // Max time to read request
		WriteTimeout: 10 * time.Second, // Max time to write response (Note: Hijacked CONNECT connections bypass this)
		IdleTimeout:  60 * time.Second, // Max time between keep-alive requests
	}

	logger.Info("Starting proxy server", slog.String("addr", listenAddr))
	if err := server.ListenAndServe(); err != nil {
		logger.Error("Server failed", slog.String("error", err.Error()))
	}
}

// ServeHTTP function is http server handle
func (p *ProxyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 5. Client Request JSON Log
	p.logger.Info("Incoming request",
		slog.String("method", r.Method),
		slog.String("host", r.Host),
		slog.String("url", r.URL.String()),
		slog.String("remote_addr", r.RemoteAddr),
		slog.String("user_agent", r.UserAgent()),
	)

	// 6. Route: Proxy vs Non-Proxy requests
	// A request is a proxy request if the URL is absolute (HTTP) or the method is CONNECT (HTTPS)
	isProxyRequest := r.URL.IsAbs() || (r.Method == http.MethodConnect)

	if !isProxyRequest {
		p.serveSimpleWebpage(w, r)
		return
	}

	if proxyAuth {
		// 7. Proxy Authentication Check
		if !p.checkAuth(r, proxyUsername, proxyPassword) {
			w.Header().Set("Proxy-Authenticate", `Basic realm="Proxy"`)
			w.Header().Set("Connection", "keep-alive")
			w.Header().Set("Proxy-Connection", "keep-alive")
			http.Error(w, "407 Proxy Authentication Required", http.StatusProxyAuthRequired)
			return
		}
	}

	if r.Method == http.MethodConnect {
		p.handleHTTPSProxy(w, r)
	} else {
		p.handleHTTPProxy(w, r)
	}
}

func (p *ProxyServer) checkAuth(r *http.Request, username, password string) bool {
	authHeader := r.Header.Get("Proxy-Authorization")
	if authHeader == "" {
		return false
	}

	// Format: "Basic <base64(user:pass)>"
	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || parts[0] != "Basic" {
		return false
	}

	payload, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}

	pair := strings.SplitN(string(payload), ":", 2)
	if len(pair) != 2 {
		return false
	}

	return pair[0] == proxyUsername && pair[1] == proxyPassword
}

func (p *ProxyServer) serveSimpleWebpage(w http.ResponseWriter, r *http.Request) {
	file, err := os.Open("index.htm")
	if os.IsNotExist(err) {
		file, err = os.Open("index.html")
		if os.IsNotExist(err) {
			http.Error(w, "404 Not Found", http.StatusNotFound)
			return
		}
	}
	defer file.Close()

	fileInfo, err := file.Stat()
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", fileInfo.Size()))
	w.WriteHeader(http.StatusOK)

	_, err = io.Copy(w, file)
	if err != nil {
		p.logger.Error("Not found index.htm or index.html file.")
		http.Error(w, "404 Not Found", http.StatusNotFound)
	}
}

// handleHTTPSProxy processes normal, encrypted HTTP traffic passing through the proxy
func (p *ProxyServer) handleHTTPSProxy(w http.ResponseWriter, r *http.Request) {
	var destConn net.Conn
	var err error

	if socksEnable {

		var auth *proxy.Auth
		if socksAuth {
			auth = &proxy.Auth{
				User:     socksUser,
				Password: socksPass,
			}
		}

		// Connect to the target destination host via SOCKS5
		dialer, err := proxy.SOCKS5("tcp", socksAddr, auth, proxy.Direct)
		if err != nil {
			http.Error(w, "Failed to configure upstream proxy", http.StatusInternalServerError)
			p.logger.Error("SOCKS5 config error: %v", err)
			return
		}

		// Connect to the target destination host via SOCKS5
		destConn, err = dialer.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, "Failed to connect to destination", http.StatusBadGateway)
			p.logger.Error("SOCKS5 dial error to %s", r.Host, slog.String("error", err.Error()))
			return
		}

	} else {
		// Dial destination
		destConn, err = net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, "502 Bad Gateway", http.StatusBadGateway)
			p.logger.Error("HTTPS connect error", slog.String("error", err.Error()))
			return
		}
	}

	defer destConn.Close()

	// Hijack the client connection
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "500 Internal Server Error: Hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		p.logger.Error("Hijacking error", slog.String("error", err.Error()))
		http.Error(w, "500 Internal Server Error", http.StatusInternalServerError)
		return
	}
	defer clientConn.Close()

	w.WriteHeader(http.StatusOK)
	// NOW write the raw connection success bytes directly to the hijacked connection socket
	_, err = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	if err != nil {
		p.logger.Error("Failed to write proxy handshake", slog.String("error", err.Error()))
		return
	}

	// Pipe connections bi-directionally
	errChan := make(chan error, 2)
	go p.transfer(destConn, clientConn, errChan)
	go p.transfer(clientConn, destConn, errChan)

	// Wait for one side to close or error out
	<-errChan
}

// handleHTTPProxy processes normal, unencrypted HTTP traffic passing through the proxy
func (p *ProxyServer) handleHTTPProxy(w http.ResponseWriter, r *http.Request) {
	// Outbound request URL must be parsed from the absolute URL coming from the client
	outReq, err := http.NewRequest(r.Method, r.URL.String(), r.Body)
	if err != nil {
		http.Error(w, "500 Internal Server Error", http.StatusInternalServerError)
		p.logger.Error("Failed to create outbound request", slog.String("error", err.Error()))
		return
	}

	// Copy original request headers to outbound request
	for k, vv := range r.Header {
		for _, v := range vv {
			outReq.Header.Add(k, v)
		}
	}

	// Remove proxy-specific Hop-by-Hop headers before forwarding
	p.removeHopByHopHeaders(outReq.Header)

	// Dynamically modify transport dialer if SOCKS5 is enabled
	if socksEnable {
		var auth *proxy.Auth

		if socksAuth {
			auth = &proxy.Auth{
				User:     socksUser,
				Password: socksPass,
			}
		}

		dialer, err := proxy.SOCKS5("tcp", socksAddr, auth, proxy.Direct)
		if err != nil {
			http.Error(w, "500 Internal Server Error", http.StatusInternalServerError)
			p.logger.Error("SOCKS5 configuration error", slog.String("error", err.Error()))
			return
		}

		// Inject SOCKS5 dialer exclusively into this request path
		if transport, ok := p.client.Transport.(*http.Transport); ok {
			// Cloning/Overriding Dial for this specific scenario
			transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialer.Dial(network, addr)
			}
		}
	} else {
		// Restore default direct network dialer if SOCKS5 is disabled
		if transport, ok := p.client.Transport.(*http.Transport); ok {
			transport.DialContext = (&net.Dialer{
				Timeout:   ProxyTimeout,
				KeepAlive: 30 * time.Second,
			}).DialContext
		}
	}

	// Execute the HTTP request out to the web
	resp, err := p.client.Do(outReq)
	if err != nil {
		http.Error(w, "502 Bad Gateway", http.StatusBadGateway)
		p.logger.Error("HTTP request forwarding failed", slog.String("error", err.Error()))
		return
	}
	defer resp.Body.Close()

	// Copy response headers back to client
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	p.removeHopByHopHeaders(w.Header())

	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

func (p *ProxyServer) transfer(destination io.WriteCloser, source io.ReadCloser, errChan chan error) {
	_, err := io.Copy(destination, source)
	errChan <- err
}

func (p *ProxyServer) removeHopByHopHeaders(h http.Header) {
	hopByHop := []string{
		"Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Te",
		"Trailers",
		"Transfer-Encoding",
		"Upgrade",
	}
	for _, header := range hopByHop {
		h.Del(header)
	}
}
