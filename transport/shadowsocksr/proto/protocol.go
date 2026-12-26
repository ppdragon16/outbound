package proto

import (
	"strings"
	"sync"
)

type creator func() IProtocol

var (
	creatorMapMu sync.RWMutex
	creatorMap   = make(map[string]creator)
)

type IProtocol interface {
	InitWithServerInfo(s *ServerInfo)
	Encode(data []byte) ([]byte, error)
	Decode(data []byte) ([]byte, int, error)
	EncodePkt(dst []byte) ([]byte, error)
	DecodePkt(data []byte) ([]byte, error)
	SetData(data interface{})
	GetData() interface{}
	GetOverhead() int
}

type AuthData struct {
	clientID     []byte
	connectionID uint32
}

func register(name string, c creator) {
	creatorMapMu.Lock()
	defer creatorMapMu.Unlock()
	creatorMap[name] = c
}

func NewProtocol(name string) IProtocol {
	creatorMapMu.RLock()
	c, ok := creatorMap[strings.ToLower(name)]
	creatorMapMu.RUnlock()
	if ok {
		return c()
	}
	return nil
}

type ServerInfo struct {
	Param string

	TcpMss   int
	IV       []byte
	Key      []byte
	AddrLen  int
	Overhead int
}
