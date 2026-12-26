package proto

func init() {
	register("origin", NewOrigin)
}

type origin struct {
	ServerInfo
}

func NewOrigin() IProtocol {
	a := &origin{}
	return a
}

func (o *origin) InitWithServerInfo(s *ServerInfo) {
	o.ServerInfo = *s
}

func (a *origin) EncodePkt(dst []byte) ([]byte, error) {
	return dst, nil
}

func (a *origin) DecodePkt(in []byte) (out []byte, err error) {
	return in, nil
}

func (o *origin) Encode(data []byte) (encryptedData []byte, err error) {
	return data, nil
}

func (o *origin) Decode(data []byte) ([]byte, int, error) {
	return data, len(data), nil
}

func (o *origin) SetData(data interface{}) {

}

func (o *origin) GetData() interface{} {
	return nil
}

func (o *origin) GetOverhead() int {
	return 0
}
