package server

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"github.com/echidna-ac/echidna-discord-bot/protocol"
	"github.com/echidna-ac/echidna-discord-bot/webhook"
)

type PendingProbe struct {
	Type   uint8
	Nonce  [16]byte
	SentAt time.Time
}

type Session struct {
	ID                 uint64
	Addr               *net.UDPAddr
	ServerPriv         *ecdh.PrivateKey
	ClientNonce        [32]byte
	ServerNonce        [32]byte
	SessionKey         []byte
	Active             bool
	Gamertag           string
	XUID               uint64
	GameVersion        string
	TargetServer       string
	LastSeen           time.Time
	TxSeq              uint32
	RxSeq              uint32
	AckBits            uint32
	NextProbeID        uint32
	MissedProbes       int
	PendingProbes      map[uint32]PendingProbe
	ASLRFingerprint    uint64
	LastRDTSCDelta     uint64
	LastStateChainHash [32]byte
	LastAttestTick     uint64
}

type BotServer struct {
	conn    *net.UDPConn
	batcher *webhook.Batcher
	mu      sync.Mutex
	bySID   map[uint64]*Session
	byAddr  map[string]*Session
	nextSID uint64
	quit    chan struct{}
}

func NewBotServer(bindAddr string, batcher *webhook.Batcher) (*BotServer, error) {
	addr, err := net.ResolveUDPAddr("udp", bindAddr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, err
	}
	return &BotServer{
		conn:    conn,
		batcher: batcher,
		bySID:   make(map[uint64]*Session),
		byAddr:  make(map[string]*Session),
		nextSID: 1,
		quit:    make(chan struct{}),
	}, nil
}

func (s *BotServer) Addr() string {
	return s.conn.LocalAddr().String()
}

func (s *BotServer) Run() {
	go s.probeLoop()

	buf := make([]byte, 2048)
	for {
		n, remote, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-s.quit:
				return
			default:
				continue
			}
		}
		pktCopy := make([]byte, n)
		copy(pktCopy, buf[:n])
		s.handleDatagram(pktCopy, remote)
	}
}

func (s *BotServer) Close() {
	close(s.quit)
	_ = s.conn.Close()
}

func (s *BotServer) playerLabel(sess *Session, remote *net.UDPAddr) string {
	if sess != nil && sess.Gamertag != "" {
		return fmt.Sprintf("%s (xuid=%d)", sess.Gamertag, sess.XUID)
	}
	if remote != nil {
		return remote.IP.String()
	}
	return "Unknown"
}

func (s *BotServer) handleDatagram(data []byte, remote *net.UDPAddr) {
	if len(data) < protocol.HeaderBytes+protocol.HMACTagBytes {
		return
	}
	pktType := data[6]
	sid := binary.BigEndian.Uint64(data[8:16])

	s.mu.Lock()
	var sess *Session
	if sid != 0 {
		sess = s.bySID[sid]
	}
	if sess == nil && pktType == protocol.PktC2SHello {
		sess = s.byAddr[remote.String()]
	}
	var key []byte
	if sess != nil && sess.Active {
		key = sess.SessionKey
	}
	s.mu.Unlock()

	hdr, payload, err := protocol.OpenPacket(data, key)
	if err != nil {
		s.batcher.Enqueue(webhook.ChannelFailed, s.playerLabel(sess, remote),
			fmt.Sprintf("packet rejected ip=%s err=%v", remote.String(), err))
		return
	}

	if sess != nil {
		s.mu.Lock()
		sess.LastSeen = time.Now()
		sess.Addr = remote
		if hdr.Seq > sess.RxSeq {
			shift := hdr.Seq - sess.RxSeq
			if shift >= 32 {
				sess.AckBits = 0
			} else {
				sess.AckBits <<= shift
			}
			sess.AckBits |= 1 << (shift - 1)
			sess.RxSeq = hdr.Seq
		}
		s.mu.Unlock()
	}

	switch hdr.Type {
	case protocol.PktC2SHello:
		s.handleHello(payload, remote)
	case protocol.PktC2SAuthConfirm:
		s.handleAuthConfirm(sess, payload, remote)
	case protocol.PktC2SDisconnect:
		s.handleDisconnect(sess, payload)
	case protocol.PktC2SProbeResp:
		s.handleProbeResp(sess, payload)
	case protocol.PktC2STickTelemetry:
		return
	case protocol.PktC2SCombatEvent:
		s.handleCombatEvent(sess, payload)
	case protocol.PktC2SDetectionFlag:
		s.handleDetectionFlag(sess, payload)
	}
}

func (s *BotServer) sendPacket(sess *Session, pktType uint8, flags uint8, payload []byte) {
	s.mu.Lock()
	sess.TxSeq++
	hdr := protocol.Header{
		Type:      pktType,
		Flags:     flags,
		SessionID: sess.ID,
		Seq:       sess.TxSeq,
		Ack:       sess.RxSeq,
		AckBits:   sess.AckBits,
	}
	var key []byte
	if sess.Active {
		key = sess.SessionKey
	}
	addr := sess.Addr
	s.mu.Unlock()

	pkt, err := protocol.SealPacket(hdr, payload, key)
	if err != nil {
		return
	}
	_, _ = s.conn.WriteToUDP(pkt, addr)
}

func (s *BotServer) handleHello(payload []byte, remote *net.UDPAddr) {
	if len(payload) < 4 {
		return
	}
	cur := payload[4:]
	gameVer, cur, err := protocol.ReadStr(cur)
	if err != nil || len(cur) < 32+32+8+8+16 {
		s.batcher.Enqueue(webhook.ChannelFailed, remote.IP.String(),
			fmt.Sprintf("malformed C2S_HELLO from %s", remote.String()))
		return
	}

	var clientNonce [32]byte
	copy(clientNonce[:], cur[:32])
	cur = cur[32:]

	clientPub := make([]byte, 32)
	copy(clientPub, cur[:32])
	cur = cur[32:]

	xuid := binary.BigEndian.Uint64(cur[:8])
	cur = cur[8:]
	cur = cur[8:]
	cur = cur[16:]

	gamertag, cur, err := protocol.ReadStr(cur)
	if err != nil || len(cur) < 32 {
		s.batcher.Enqueue(webhook.ChannelFailed, remote.IP.String(),
			fmt.Sprintf("malformed C2S_HELLO identity from %s", remote.String()))
		return
	}
	cur = cur[32:]
	serverAddr, _, _ := protocol.ReadStr(cur)

	serverPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		line := fmt.Sprintf("handshake key generation failed ip=%s err=%v", remote.String(), err)
		log.Printf("[AUTH] %s", line)
		s.batcher.Enqueue(webhook.ChannelFailed, remote.IP.String(), line)
		return
	}

	var serverNonce [32]byte
	copy(serverNonce[:], protocol.RandomBytes(32))

	sessKey, err := protocol.DeriveSessionKey(serverPriv, clientPub, clientNonce[:], serverNonce[:])
	if err != nil {
		s.batcher.Enqueue(webhook.ChannelFailed, fmt.Sprintf("%s (xuid=%d)", gamertag, xuid),
			fmt.Sprintf("handshake key derivation failed ip=%s err=%v", remote.String(), err))
		return
	}

	s.mu.Lock()
	var replaced *Session
	if old := s.byAddr[remote.String()]; old != nil {
		replaced = old
		delete(s.bySID, old.ID)
		delete(s.byAddr, remote.String())
	}
	sid := s.nextSID
	s.nextSID++
	sess := &Session{
		ID:            sid,
		Addr:          remote,
		ServerPriv:    serverPriv,
		ClientNonce:   clientNonce,
		ServerNonce:   serverNonce,
		SessionKey:    sessKey,
		Gamertag:      gamertag,
		XUID:          xuid,
		GameVersion:   gameVer,
		TargetServer:  serverAddr,
		LastSeen:      time.Now(),
		PendingProbes: make(map[uint32]PendingProbe),
	}
	s.bySID[sid] = sess
	s.byAddr[remote.String()] = sess
	s.mu.Unlock()

	if replaced != nil && replaced.Active {
		line := fmt.Sprintf("DISCONNECTED ip=%s target=%s reason=session_replaced", replaced.Addr.IP.String(), replaced.TargetServer)
		log.Printf("[DISC] player=%q xuid=%d %s", replaced.Gamertag, replaced.XUID, line)
		s.batcher.Enqueue(webhook.ChannelConnections, s.playerLabel(replaced, replaced.Addr), line)
	}
	line := fmt.Sprintf("CONNECTING ip=%s mc=%s target=%s", remote.IP.String(), gameVer, serverAddr)
	log.Printf("[CONN] player=%q xuid=%d %s", gamertag, xuid, line)
	s.batcher.Enqueue(webhook.ChannelConnections, s.playerLabel(sess, remote), line)

	resp := make([]byte, 0, 32+32+4)
	resp = append(resp, serverPriv.PublicKey().Bytes()...)
	resp = append(resp, serverNonce[:]...)
	var flags [4]byte
	binary.BigEndian.PutUint32(flags[:], 0x01)
	resp = append(resp, flags[:]...)

	s.sendPacket(sess, protocol.PktS2CChallenge, 0x01, resp)
}

func (s *BotServer) handleAuthConfirm(sess *Session, payload []byte, remote *net.UDPAddr) {
	if sess == nil || len(payload) < 32 {
		line := fmt.Sprintf("AUTH_FAILED ip=%s reason=invalid_or_missing_session", remote.String())
		log.Printf("[AUTH] %s", line)
		s.batcher.Enqueue(webhook.ChannelFailed, s.playerLabel(sess, remote), line)
		return
	}

	mac := hmac.New(sha256.New, sess.SessionKey)
	mac.Write(sess.ClientNonce[:])
	mac.Write(sess.ServerNonce[:])
	expected := mac.Sum(nil)
	if !hmac.Equal(payload[:32], expected) {
		line := fmt.Sprintf("AUTH_FAILED ip=%s reason=hmac_mismatch", remote.String())
		log.Printf("[AUTH] player=%q %s", sess.Gamertag, line)
		s.batcher.Enqueue(webhook.ChannelFailed, s.playerLabel(sess, remote), line)
		return
	}

	s.mu.Lock()
	sess.Active = true
	s.mu.Unlock()

	log.Printf("[CONN] player=%q xuid=%d game=%s target=%s ip=%s",
		sess.Gamertag, sess.XUID, sess.GameVersion, sess.TargetServer, remote.String())

	s.batcher.Enqueue(webhook.ChannelConnections, s.playerLabel(sess, remote),
		fmt.Sprintf("CONNECTED ip=%s mc=%s target=%s", remote.IP.String(), sess.GameVersion, sess.TargetServer))

	welcome := make([]byte, 8)
	binary.BigEndian.PutUint32(welcome[0:4], 100)
	binary.BigEndian.PutUint32(welcome[4:8], uint32(protocol.ProbeInterval/time.Millisecond))
	s.sendPacket(sess, protocol.PktS2CWelcome, 0x01, welcome)
}

func disconnectReason(raw byte) string {
	switch raw {
	case 1:
		return "player_left"
	case 2:
		return "game_shutdown"
	case 3:
		return "signature_failure"
	case 4:
		return "tamper_detected"
	case 255:
		return "timeout"
	default:
		return fmt.Sprintf("unknown_%d", raw)
	}
}

func (s *BotServer) handleDisconnect(sess *Session, payload []byte) {
	if sess == nil {
		return
	}
	reason := "unspecified"
	detail := ""
	if len(payload) > 0 {
		reason = disconnectReason(payload[0])
		if len(payload) > 1 {
			if parsed, rest, err := protocol.ReadStr(payload[1:]); err == nil && len(rest) == 0 {
				detail = parsed
			}
		}
	}
	s.mu.Lock()
	delete(s.bySID, sess.ID)
	delete(s.byAddr, sess.Addr.String())
	s.mu.Unlock()

	log.Printf("[DISC] player=%q xuid=%d ip=%s reason=%s detail=%q", sess.Gamertag, sess.XUID, sess.Addr.String(), reason, detail)
	s.batcher.Enqueue(webhook.ChannelConnections, s.playerLabel(sess, sess.Addr),
		fmt.Sprintf("DISCONNECTED ip=%s target=%s reason=%s detail=%q", sess.Addr.IP.String(), sess.TargetServer, reason, detail))
}

func (s *BotServer) handleProbeResp(sess *Session, payload []byte) {
	if sess == nil || len(payload) < 4+1+8+4 {
		return
	}
	probeID := binary.BigEndian.Uint32(payload[0:4])
	probeType := payload[4]
	gameTick := binary.BigEndian.Uint64(payload[5:13])
	resLen := int(binary.BigEndian.Uint32(payload[13:17]))
	if len(payload) < 17+resLen {
		s.batcher.Enqueue(webhook.ChannelFailed, s.playerLabel(sess, sess.Addr),
			fmt.Sprintf("probe_resp truncated probe_id=%d", probeID))
		return
	}
	res := payload[17 : 17+resLen]

	s.mu.Lock()
	rec, ok := sess.PendingProbes[probeID]
	if ok {
		delete(sess.PendingProbes, probeID)
		sess.MissedProbes = 0
	}
	s.mu.Unlock()

	if !ok {
		s.batcher.Enqueue(webhook.ChannelFailed, s.playerLabel(sess, sess.Addr),
			fmt.Sprintf("unsolicited or malformed probe_id=%d", probeID))
		return
	}

	switch probeType {
	case protocol.ProbeHeartbeatNonce:
		if len(res) >= 24 {
			mac := hmac.New(sha256.New, sess.SessionKey)
			mac.Write(rec.Nonce[:])
			if !hmac.Equal(res[:16], mac.Sum(nil)[:16]) {
				s.batcher.Enqueue(webhook.ChannelFailed, s.playerLabel(sess, sess.Addr),
					fmt.Sprintf("heartbeat probe HMAC mismatch tick=%d", gameTick))
			}
		}
	case protocol.ProbeIntegrityAudit:
		if len(res) >= 18 {
			dbgFlags := binary.BigEndian.Uint32(res[4:8])
			if dbgFlags != 0 {
				s.batcher.Enqueue(webhook.ChannelFailed, s.playerLabel(sess, sess.Addr),
					fmt.Sprintf("tamper self-report debugger_flags=0x%X tick=%d", dbgFlags, gameTick))
			}
		}
	case protocol.ProbeRuntimeAttestation:
		if len(res) >= 64 {
			aslrFP := binary.BigEndian.Uint64(res[0:8])
			rdtscDelta := binary.BigEndian.Uint64(res[8:16])
			var chain [32]byte
			copy(chain[:], res[24:56])
			s.mu.Lock()
			if aslrFP == 0 {
				s.batcher.Enqueue(webhook.ChannelFailed, s.playerLabel(sess, sess.Addr),
					fmt.Sprintf("spoof detected: zero ASLR fingerprint tick=%d", gameTick))
			} else if sess.ASLRFingerprint == 0 {
				sess.ASLRFingerprint = aslrFP
			} else if sess.ASLRFingerprint != aslrFP {
				s.batcher.Enqueue(webhook.ChannelFailed, s.playerLabel(sess, sess.Addr),
					fmt.Sprintf("spoof detected: ASLR fingerprint mutated tick=%d", gameTick))
			}
			if rdtscDelta == 0 || (sess.LastRDTSCDelta != 0 && sess.LastRDTSCDelta == rdtscDelta) {
				s.batcher.Enqueue(webhook.ChannelFailed, s.playerLabel(sess, sess.Addr),
					fmt.Sprintf("spoof detected: synthetic RDTSC delta=%d tick=%d", rdtscDelta, gameTick))
			}
			sess.LastRDTSCDelta = rdtscDelta
			if gameTick > sess.LastAttestTick && sess.LastAttestTick > 0 && chain == sess.LastStateChainHash {
				s.batcher.Enqueue(webhook.ChannelFailed, s.playerLabel(sess, sess.Addr),
					fmt.Sprintf("spoof detected: frozen state chain tick=%d", gameTick))
			}
			sess.LastStateChainHash = chain
			sess.LastAttestTick = gameTick
			s.mu.Unlock()
		}
	}
}

func (s *BotServer) handleCombatEvent(sess *Session, payload []byte) {
	if sess == nil || len(payload) < 8+24+8+8+24+8+8+2+4 {
		return
	}
	tick := binary.BigEndian.Uint64(payload[0:8])
	dist := protocol.ReadFloat32(payload[80:84])
	margin := protocol.ReadFloat32(payload[84:88])
	attacks := binary.BigEndian.Uint16(payload[88:90])
	rtt := binary.BigEndian.Uint32(payload[90:94])
	line := fmt.Sprintf("[COMBAT] tick=%d reach=%.3f hitbox_margin=%.3f attacks=%d rtt_ms=%d", tick, dist, margin, attacks, rtt)
	log.Printf("[COMBAT] player=%q %s", sess.Gamertag, line)
	s.batcher.Enqueue(webhook.ChannelLogs, s.playerLabel(sess, sess.Addr), line)
}

func (s *BotServer) handleDetectionFlag(sess *Session, payload []byte) {
	if sess == nil || len(payload) < 2+1+4+8+2 {
		return
	}
	checkID := binary.BigEndian.Uint16(payload[0:2])
	sev := payload[2]
	vl := protocol.ReadFloat32(payload[3:7])
	tick := binary.BigEndian.Uint64(payload[7:15])
	details, _, _ := protocol.ReadStr(payload[15:])

	name := protocol.CheckName(checkID)
	line := fmt.Sprintf("[FLAG] %s (0x%04X) sev=%d vl=%.2f tick=%d %s",
		name, checkID, sev, vl, tick, details)

	log.Printf("[FLAG] player=%q %s", sess.Gamertag, line)

	if (checkID & protocol.CheckCategoryMask) == protocol.CheckCategoryTamper {
		s.batcher.Enqueue(webhook.ChannelFailed, s.playerLabel(sess, sess.Addr), line)
		return
	}
	s.batcher.Enqueue(webhook.ChannelLogs, s.playerLabel(sess, sess.Addr), line)
}

func (s *BotServer) probeLoop() {
	ticker := time.NewTicker(protocol.ProbeInterval)
	defer ticker.Stop()

	probeRotation := []uint8{
		protocol.ProbeHeartbeatNonce,
		protocol.ProbeMemorySlice,
		protocol.ProbeWorldSample,
		protocol.ProbeBedsimOracle,
		protocol.ProbeIntegrityAudit,
		protocol.ProbeRuntimeAttestation,
	}

	for {
		select {
		case <-s.quit:
			return
		case <-ticker.C:
			now := time.Now()
			type toSend struct {
				sess    *Session
				payload []byte
			}
			var sends []toSend
			var expired []*Session

			s.mu.Lock()
			for _, sess := range s.bySID {
				if now.Sub(sess.LastSeen) > protocol.SessionIdleLimit {
					expired = append(expired, sess)
					continue
				}
				if !sess.Active {
					continue
				}
				for pid, rec := range sess.PendingProbes {
					if now.Sub(rec.SentAt) > protocol.ProbeTimeout {
						delete(sess.PendingProbes, pid)
						sess.MissedProbes++
						s.batcher.Enqueue(webhook.ChannelFailed, s.playerLabel(sess, sess.Addr),
							fmt.Sprintf("probe timeout probe_id=%d missed=%d/%d",
								pid, sess.MissedProbes, protocol.MaxMissedProbes))
					}
				}
				sess.NextProbeID++
				pid := sess.NextProbeID
				pType := probeRotation[int(pid)%len(probeRotation)]
				var nonce [16]byte
				copy(nonce[:], protocol.RandomBytes(16))

				sess.PendingProbes[pid] = PendingProbe{
					Type:   pType,
					Nonce:  nonce,
					SentAt: now,
				}

				buf := make([]byte, 4+1+16+4+4)
				binary.BigEndian.PutUint32(buf[0:4], pid)
				buf[4] = pType
				copy(buf[5:21], nonce[:])
				binary.BigEndian.PutUint32(buf[21:25], 0)
				binary.BigEndian.PutUint32(buf[25:29], 64)

				sends = append(sends, toSend{sess: sess, payload: buf})
			}
			for _, sess := range expired {
				delete(s.bySID, sess.ID)
				delete(s.byAddr, sess.Addr.String())
			}
			s.mu.Unlock()

			for _, sess := range expired {
				if sess.Active {
					s.batcher.Enqueue(webhook.ChannelConnections, s.playerLabel(sess, sess.Addr),
						fmt.Sprintf("DISCONNECTED ip=%s target=%s reason=timeout", sess.Addr.IP.String(), sess.TargetServer))
				} else {
					s.batcher.Enqueue(webhook.ChannelFailed, s.playerLabel(sess, sess.Addr),
						fmt.Sprintf("handshake incomplete timeout ip=%s", sess.Addr.IP.String()))
				}
			}

			for _, item := range sends {
				s.sendPacket(item.sess, protocol.PktS2CProbeReq, 0x01, item.payload)
			}
		}
	}
}
