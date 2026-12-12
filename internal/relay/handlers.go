package relay

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/kageroumado/piru-relay/internal/push"
	"github.com/kageroumado/piru-relay/internal/store"
	"github.com/kageroumado/piru-relay/wire"
)

func mailboxKey(mb string) string { return "m:" + mb }
func slotKey(slot string) string  { return "j:" + slot }

// send: POST /v1/send {"to":[mailbox…], "blob":b64} → {} when every recipient took the item,
// {"full":[mailbox…]} naming those that had no room when some did, and 507 when none did. Each
// recipient's item gets its own id (see store.Send), so there is no id to return.
//
// A send is charged its blob's length plus ItemCharge per recipient. Before anything is stored,
// the database must stay under StoreBudget, the disk above MinFreeBytes and the caller's network
// within its share (503, see admitStore), and the caller's IP within IPBytesPerDay (429). The
// charge for recipients that had no room is given back.
func (s *Server) send(w http.ResponseWriter, r *http.Request, req *request) {
	release, ok := s.acquireSlot(w, r, s.sendSlots, req.ip)
	if !ok {
		s.busy(w, refusedSends)
		return
	}
	defer release()
	req.releaseUpload()
	var body struct {
		To   []string `json:"to"`
		Blob string   `json:"blob"`
	}
	if err := decodeJSON(req.body, &body); err != nil {
		writeError(w, http.StatusBadRequest, "malformed body")
		return
	}
	if len(body.To) < 1 || len(body.To) > s.lim.MaxRecipients {
		writeError(w, http.StatusBadRequest, "1 to 32 recipients")
		return
	}
	seen := make(map[string]bool, len(body.To))
	for _, to := range body.To {
		if !wire.ValidMailboxID(to) || seen[to] {
			writeError(w, http.StatusBadRequest, "bad recipient")
			return
		}
		seen[to] = true
	}
	// The length check on the text comes first, so an oversized blob is refused without
	// decoding it.
	if len(body.Blob) > (wire.MaxBlob*4+2)/3 {
		writeError(w, http.StatusRequestEntityTooLarge, "blob too large")
		return
	}
	blob, err := wire.Decode(body.Blob)
	if err != nil {
		writeError(w, http.StatusBadRequest, "malformed blob")
		return
	}
	if len(blob) > wire.MaxBlob {
		writeError(w, http.StatusRequestEntityTooLarge, "blob too large")
		return
	}
	if !wire.IsBucket(len(blob)) {
		writeError(w, http.StatusBadRequest, "blob length is not a bucket size")
		return
	}
	size := int64(len(blob))
	charge := size + int64(len(body.To))*s.lim.ItemCharge
	if !s.chargeStore(w, req, charge) {
		return
	}
	sent, err := s.store.Send(req.mailbox, req.network, body.To, blob, req.now, store.Caps{
		MaxItems: s.lim.MailboxMaxItems, MaxBytes: s.lim.MailboxMaxBytes,
		StrangerMaxItems: s.lim.StrangerMaxItems, StrangerMaxBytes: s.lim.StrangerMaxBytes,
		NetworkMaxItems: s.lim.NetworkMaxItems, NetworkMaxBytes: s.lim.NetworkMaxBytes,
		ItemCharge: s.lim.ItemCharge,
	}, store.Lifetimes{
		Known: int64(s.lim.ItemTTL / time.Second), Unknown: int64(s.lim.UnknownItemTTL / time.Second),
	})
	s.answerWithin(w)
	switch {
	case err != nil:
		s.ipDay.give(req.ip, charge)
	case len(sent.Full) > 0:
		s.ipDay.give(req.ip, int64(len(sent.Full))*s.lim.ItemCharge)
	}
	// A bare 507: every recipient is full, and the sender named them all.
	if errors.Is(err, store.ErrFull) {
		writeError(w, http.StatusInsufficientStorage, "mailbox full")
		return
	}
	if err != nil {
		s.internal(w, "send", err)
		return
	}
	s.stats.sends.Add(1)
	// A recipient with a long-poll waiting is woken by it; the rest get a push, rarer for an item
	// from a stranger (Pusher).
	stored := make(map[string]bool, len(body.To))
	for _, to := range body.To {
		stored[to] = true
	}
	for _, f := range sent.Full {
		stored[f] = false
	}
	stranger := make(map[string]bool, len(sent.Strangers))
	for _, to := range sent.Strangers {
		stranger[to] = true
	}
	var wake, wakeStranger []string
	for _, to := range body.To {
		if !stored[to] || s.hub.notify(mailboxKey(to)) > 0 || s.pusher == nil {
			continue
		}
		if stranger[to] {
			wakeStranger = append(wakeStranger, to)
		} else {
			wake = append(wake, to)
		}
	}
	if len(wake) > 0 {
		s.pusher.Arrived(wake...)
	}
	if len(wakeStranger) > 0 {
		s.pusher.ArrivedFromStranger(wakeStranger...)
	}
	if len(sent.Full) > 0 {
		writeJSON(w, http.StatusOK, map[string][]string{"full": sent.Full})
		return
	}
	writeJSON(w, http.StatusOK, struct{}{})
}

// chargeStore admits charge more bytes from req's caller into storage and charges them to its
// IP's day, or answers the refusal: 503 when the store, the disk or the network's share has no
// room (admitStore), 429 when the IP's day is spent. A caller that then stores nothing gives the
// charge back with s.ipDay.give.
func (s *Server) chargeStore(w http.ResponseWriter, req *request, charge int64) bool {
	if reason, err := s.admitStore(req.network, charge); err != nil || reason != refusedNone {
		if err != nil {
			s.log.Error("storage check failed", "err", err)
			reason = refusedStoreBudget
		}
		s.refused[reason].Add(1)
		w.Header().Set("Retry-After", "300")
		writeError(w, http.StatusServiceUnavailable, "relay storage is full")
		return false
	}
	if !s.ipDay.take(req.ip, charge) {
		s.tooMany(w, refusedDailyBytes)
		return false
	}
	return true
}

// admitStore reports why n more charged bytes from network may not be stored, refusedNone if they may. Never past
// StoreBudget, nor below MinFreeBytes of free disk. Past half the budget, storage is contended:
// a network may then hold at most StoreBudget / (networks holding anything + 1), so networks
// that filled the store are refused while one newcomer still finds room for its full share. A
// restart draws new network tags (networkTag), and what waits from before counts for no caller.
func (s *Server) admitStore(network, n int64) (refusal, error) {
	used, err := s.store.Used()
	if err != nil {
		return refusedStoreBudget, err
	}
	if used+n > s.lim.StoreBudget {
		return refusedStoreBudget, nil
	}
	if s.free != nil {
		if free, err := s.free(); err != nil || free-n < s.lim.MinFreeBytes {
			return refusedStoreBudget, err
		}
	}
	if used+n <= s.lim.StoreBudget/2 {
		return refusedNone, nil
	}
	held, networks, err := s.store.NetworkUse(network)
	if err != nil {
		return refusedStoreBudget, err
	}
	if held == 0 {
		networks++
	}
	if held+n > s.lim.StoreBudget/(networks+1) {
		return refusedNetworkShare, nil
	}
	return refusedNone, nil
}

// inbox: GET /v1/inbox?wait=0…25&after=<item id> → {"items":[{"id","from","blob"}…]} oldest
// first; an item's id already orders it by arrival. With after, only
// items whose id sorts after it, whether or not that item still exists; a long-poll wakes only
// for those. The long-poll waits on a cheap existence check; the blobs are read, under an inbox
// slot, only once something is there, and written out as they are encoded.
func (s *Server) inbox(w http.ResponseWriter, r *http.Request, req *request) {
	q, ok := query(r, "wait", "after")
	if !ok {
		writeError(w, http.StatusBadRequest, "bad query")
		return
	}
	wait, ok := intParam(q, "wait", 0, s.lim.MaxWait, 0)
	if !ok {
		writeError(w, http.StatusBadRequest, "wait is 0 to 25")
		return
	}
	after := q.Get("after")
	if _, present := q["after"]; present && !wire.ValidItemID(after) {
		writeError(w, http.StatusBadRequest, "after is an item id")
		return
	}
	found := false
	err := s.longPoll(r, mailboxKey(req.mailbox), req, wait, func() (bool, error) {
		var err error
		found, err = s.store.HasItems(req.mailbox, after)
		return found, err
	})
	if errors.Is(err, errPollRefused) {
		s.busy(w, refusedPolls)
		return
	}
	if err != nil {
		if r.Context().Err() == nil {
			s.internal(w, "inbox", err)
		}
		return
	}
	var items []store.Item
	if found {
		release, ok := s.acquireSlot(w, r, s.inboxSlots, req.ip)
		if !ok {
			s.busy(w, refusedInbox)
			return
		}
		defer release()
		items, err = s.store.Inbox(req.mailbox, after, s.lim.InboxMaxItems, s.lim.InboxMaxBytes)
		s.answerWithin(w)
		if err != nil {
			s.internal(w, "inbox", err)
			return
		}
	}
	s.stats.delivered.Add(int64(len(items)))
	writeInbox(w, items)
}

// writeInbox writes {"items":[…]} encoding each blob straight into the response, so no
// base64 copy of the page is ever held whole.
func writeInbox(w http.ResponseWriter, items []store.Item) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, `{"items":[`)
	for i, it := range items {
		if i > 0 {
			_, _ = io.WriteString(w, ",")
		}
		id, _ := json.Marshal(it.ID)
		from, _ := json.Marshal(it.From)
		_, _ = fmt.Fprintf(w, `{"id":%s,"from":%s,"blob":"`, id, from)
		enc := base64.NewEncoder(base64.RawURLEncoding, w)
		_, _ = enc.Write(it.Blob)
		_ = enc.Close()
		_, _ = io.WriteString(w, `"}`)
	}
	_, _ = io.WriteString(w, "]}\n")
}

// errPollRefused reports a long-poll that found nothing and could not wait: the handler answers
// 503 with Retry-After, so a client backs off instead of asking again at once.
var errPollRefused = errors.New("relay: no poll slot free")

// longPoll calls read until it reports something or wait seconds pass, waking on notify(key).
// A cancelled request returns its context error. Waiting takes a poll slot; with none free
// (PollsPerMailbox for the caller's mailbox, PollsPerIP for its IP and twice that for its
// network, or PollsTotal in all) it reads once, and returns errPollRefused if read found nothing.
func (s *Server) longPoll(r *http.Request, key string, req *request, wait int, read func() (bool, error)) error {
	req.releaseUpload()
	refused := false
	if wait > 0 {
		caps := append(ipCaps(req.ip, s.lim.PollsPerIP), slotCap{key: "m:" + req.mailbox, cap: int64(s.lim.PollsPerMailbox)})
		release, ok := s.polls.tryAcquire(caps...)
		if !ok {
			wait, refused = 0, true
		} else {
			defer release()
		}
	}
	var timeout <-chan time.Time
	if wait > 0 {
		t := time.NewTimer(time.Duration(wait) * time.Second)
		defer t.Stop()
		timeout = t.C
	}
	for {
		woke, done := s.hub.watch(key)
		found, err := read()
		if err != nil || found || wait == 0 {
			done()
			if err == nil && !found && refused {
				return errPollRefused
			}
			return err
		}
		select {
		case <-woke:
			done()
		case <-timeout:
			done()
			return nil
		case <-r.Context().Done():
			done()
			return r.Context().Err()
		}
	}
}

// ack: POST /v1/ack {"ids":[…]} → 204
func (s *Server) ack(w http.ResponseWriter, _ *http.Request, req *request) {
	var body struct {
		IDs []string `json:"ids"`
	}
	if err := decodeJSON(req.body, &body); err != nil {
		writeError(w, http.StatusBadRequest, "malformed body")
		return
	}
	if len(body.IDs) == 0 || len(body.IDs) > s.lim.AckMaxIDs {
		writeError(w, http.StatusBadRequest, "1 to 1024 ids")
		return
	}
	for _, id := range body.IDs {
		if !wire.ValidItemID(id) {
			writeError(w, http.StatusBadRequest, "bad id")
			return
		}
	}
	n, err := s.store.Ack(req.mailbox, body.IDs, req.now.UnixMicro())
	if err != nil {
		s.internal(w, "ack", err)
		return
	}
	s.stats.acked.Add(n)
	w.WriteHeader(http.StatusNoContent)
}

// putPush: PUT /v1/push {"platform":"apns"|"fcm","token","sandbox":bool} → 204
func (s *Server) putPush(w http.ResponseWriter, _ *http.Request, req *request) {
	var body struct {
		Platform *string `json:"platform"`
		Token    *string `json:"token"`
		Sandbox  *bool   `json:"sandbox"`
	}
	if err := decodeJSON(req.body, &body); err != nil || body.Platform == nil || body.Token == nil || body.Sandbox == nil {
		writeError(w, http.StatusBadRequest, "malformed body")
		return
	}
	if !push.ValidToken(*body.Platform, *body.Token) {
		writeError(w, http.StatusBadRequest, "bad platform or token")
		return
	}
	sandbox := *body.Sandbox && *body.Platform == push.PlatformAPNs
	if err := s.store.SetPush(req.mailbox, store.PushTarget{Platform: *body.Platform, Token: *body.Token, Sandbox: sandbox}, req.now.Unix()); err != nil {
		s.internal(w, "push", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// deletePush: DELETE /v1/push → 204
func (s *Server) deletePush(w http.ResponseWriter, _ *http.Request, req *request) {
	if err := s.store.ClearPush(req.mailbox); err != nil {
		s.internal(w, "push", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// deleteMailbox: DELETE /v1/mailbox → 204. The mailbox's items and push token go with it.
func (s *Server) deleteMailbox(w http.ResponseWriter, _ *http.Request, req *request) {
	if err := s.store.DeleteMailbox(req.mailbox, req.now.UnixMicro()); err != nil {
		s.internal(w, "mailbox", err)
		return
	}
	s.hub.notify(mailboxKey(req.mailbox))
	w.WriteHeader(http.StatusNoContent)
}

// slot returns the request's slot id; the join lookup limit has already run in authed.
func (s *Server) slot(w http.ResponseWriter, r *http.Request) (string, bool) {
	slot := r.PathValue("slot")
	if !wire.ValidMailboxID(slot) {
		writeError(w, http.StatusBadRequest, "bad slot")
		return "", false
	}
	return slot, true
}

func (s *Server) joinLimits() store.JoinLimits {
	return store.JoinLimits{
		TTL:     int64(s.lim.JoinTTL / time.Second),
		MaxMsgs: s.lim.JoinMaxMsgs,
	}
}

// joinPost: POST /v1/join/{slot} {"msg":b64} → 204 · 409 slot full or spent. A message is
// stored like a send's blob, so it is charged its length plus ItemCharge (see chargeStore).
func (s *Server) joinPost(w http.ResponseWriter, r *http.Request, req *request) {
	slot, ok := s.slot(w, r)
	if !ok {
		return
	}
	var body struct {
		Msg string `json:"msg"`
	}
	if err := decodeJSON(req.body, &body); err != nil {
		writeError(w, http.StatusBadRequest, "malformed body")
		return
	}
	msg, err := wire.Decode(body.Msg)
	if err != nil || len(msg) == 0 {
		writeError(w, http.StatusBadRequest, "malformed msg")
		return
	}
	if len(msg) > s.lim.JoinMaxMsgBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "msg too large")
		return
	}
	charge := int64(len(msg)) + s.lim.ItemCharge
	if !s.chargeStore(w, req, charge) {
		return
	}
	if _, err := s.store.JoinPost(slot, req.mailbox, msg, req.now.Unix(), s.joinLimits()); err != nil {
		s.ipDay.give(req.ip, charge)
		if errors.Is(err, store.ErrSlotClosed) {
			writeError(w, http.StatusConflict, "slot full or spent")
			return
		}
		s.internal(w, "join", err)
		return
	}
	s.stats.joins.Add(1)
	s.hub.notify(slotKey(slot))
	w.WriteHeader(http.StatusNoContent)
}

type joinMsg struct {
	N    int    `json:"n"`
	From string `json:"from"`
	Msg  string `json:"msg"`
}

// joinRead: GET /v1/join/{slot}?after=n&wait=0…25 → {"msgs":[{"n","from","msg"}]}.
// Messages are numbered from 1; after=0 (the default) returns all. A spent or expired slot, or
// one whose two seats are held by other mailboxes, answers 409.
func (s *Server) joinRead(w http.ResponseWriter, r *http.Request, req *request) {
	slot, ok := s.slot(w, r)
	if !ok {
		return
	}
	q, ok := query(r, "after", "wait")
	if !ok {
		writeError(w, http.StatusBadRequest, "bad query")
		return
	}
	after, ok1 := intParam(q, "after", 0, s.lim.JoinMaxMsgs, 0)
	wait, ok2 := intParam(q, "wait", 0, s.lim.MaxWait, 0)
	if !ok1 || !ok2 {
		writeError(w, http.StatusBadRequest, "bad after or wait")
		return
	}
	var msgs []store.JoinMsg
	err := s.longPoll(r, slotKey(slot), req, wait, func() (bool, error) {
		var err error
		msgs, err = s.store.JoinRead(slot, req.mailbox, after, s.clock.Now().Unix())
		return len(msgs) > 0, err
	})
	if errors.Is(err, store.ErrSlotClosed) {
		writeError(w, http.StatusConflict, "slot spent or expired")
		return
	}
	if errors.Is(err, errPollRefused) {
		s.busy(w, refusedPolls)
		return
	}
	if err != nil {
		if r.Context().Err() == nil {
			s.internal(w, "join", err)
		}
		return
	}
	out := make([]joinMsg, len(msgs))
	for i, m := range msgs {
		out[i] = joinMsg{N: m.N, From: m.From, Msg: wire.Encode(m.Msg)}
	}
	writeJSON(w, http.StatusOK, map[string]any{"msgs": out})
}

// joinSpend: DELETE /v1/join/{slot} → 204 · 409 when the slot's seats are held by others
func (s *Server) joinSpend(w http.ResponseWriter, r *http.Request, req *request) {
	slot, ok := s.slot(w, r)
	if !ok {
		return
	}
	err := s.store.JoinSpend(slot, req.mailbox, req.now.Unix(), int64(s.lim.JoinTTL/time.Second))
	if errors.Is(err, store.ErrSlotClosed) {
		writeError(w, http.StatusConflict, "slot held by other mailboxes")
		return
	}
	if err != nil {
		s.internal(w, "join", err)
		return
	}
	s.hub.notify(slotKey(slot))
	w.WriteHeader(http.StatusNoContent)
}
