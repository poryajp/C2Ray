package api

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

type wsEnvelope struct {
	Type string `json:"type"`
	Data any    `json:"data"`
}

type wsClient struct {
	conn *websocket.Conn
	send chan []byte
}

// WSHub manages authenticated WebSocket subscribers for logs, traffic, and core status.
type WSHub struct {
	mu       sync.RWMutex
	clients  map[*wsClient]struct{}
	upgrader websocket.Upgrader
	devMode  bool
}

// NewWSHub constructs a WSHub ready to accept connections.
func NewWSHub() *WSHub {
	h := &WSHub{
		clients: make(map[*wsClient]struct{}),
	}
	h.upgrader = websocket.Upgrader{
		ReadBufferSize:  1024,
		WriteBufferSize: 4096,
		CheckOrigin:     h.checkOrigin,
	}
	return h
}

// SetDevMode controls whether cross-origin WebSocket upgrades are permitted.
func (h *WSHub) SetDevMode(dev bool) {
	h.mu.Lock()
	h.devMode = dev
	h.mu.Unlock()
}

func (h *WSHub) checkOrigin(r *http.Request) bool {
	h.mu.RLock()
	dev := h.devMode
	h.mu.RUnlock()
	if dev {
		return true
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

// Broadcast serializes eventType + data and dispatches it non-blockingly to all clients.
func (h *WSHub) Broadcast(eventType string, data any) {
	payload, err := json.Marshal(wsEnvelope{Type: eventType, Data: data})
	if err != nil {
		return
	}

	h.mu.RLock()
	for c := range h.clients {
		select {
		case c.send <- payload:
		default:
			// Drop frame for congested slow clients instead of stalling core broadcasts.
		}
	}
	h.mu.RUnlock()
}

func (h *WSHub) ServeWS(w http.ResponseWriter, r *http.Request, onConnect func(send func(string, any))) {
	conn, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	client := &wsClient{
		conn: conn,
		send: make(chan []byte, 1024),
	}

	h.mu.Lock()
	h.clients[client] = struct{}{}
	h.mu.Unlock()

	if onConnect != nil {
		onConnect(func(eventType string, data any) {
			if payload, err := json.Marshal(wsEnvelope{Type: eventType, Data: data}); err == nil {
				select {
				case client.send <- payload:
				default:
				}
			}
		})
	}

	go h.writePump(client)
	h.readPump(client)
}

func (h *WSHub) removeClient(c *wsClient) {
	h.mu.Lock()
	if _, ok := h.clients[c]; ok {
		delete(h.clients, c)
		close(c.send)
	}
	h.mu.Unlock()
	_ = c.conn.Close()
}

func (h *WSHub) readPump(c *wsClient) {
	defer h.removeClient(c)
	c.conn.SetReadLimit(4096)
	_ = c.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	c.conn.SetPongHandler(func(string) error {
		return c.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
	})
	for {
		if _, _, err := c.conn.ReadMessage(); err != nil {
			return
		}
	}
}

func (h *WSHub) writePump(c *wsClient) {
	ticker := time.NewTicker(25 * time.Second)
	defer func() {
		ticker.Stop()
		h.removeClient(c)
	}()

	for {
		select {
		case msg, ok := <-c.send:
			_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if !ok {
				_ = c.conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}
			if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		case <-ticker.C:
			_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}
