// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package whatsmeow

import (
	"bytes"
	"context"
	"testing"

	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/types"
	"google.golang.org/protobuf/proto"
)

type restoreFixture struct {
	data   []byte
	writes int
	fail   bool
}

func (s *restoreFixture) GetSenderKey(context.Context, string, string) ([]byte, error) {
	return s.data, nil
}
func (s *restoreFixture) PutSenderKey(_ context.Context, _, _ string, data []byte) error {
	if s.fail {
		return ErrBufferedDistribution
	}
	s.writes++
	s.data = bytes.Clone(data)
	return nil
}

func TestRestoreBufferedDistribution(t *testing.T) {
	group := types.NewJID("12345", types.GroupServer)
	env := EventBufferEnvelope{Type: "pkmsg", Version: 2, Info: types.MessageInfo{MessageSource: types.MessageSource{Chat: group, IsGroup: true, Sender: types.NewJID("12025550123", types.DefaultUserServer)}}}
	wire := append([]byte{0x33, 8, 7, 16, 3, 26, 32}, bytes.Repeat([]byte{6}, 32)...)
	wire = append(wire, 34, 33, 5)
	wire = append(wire, bytes.Repeat([]byte{9}, 32)...)
	m := &waE2E.Message{SenderKeyDistributionMessage: &waE2E.SenderKeyDistributionMessage{GroupID: proto.String(group.String()), AxolotlSenderKeyDistributionMessage: wire}}
	s := &restoreFixture{}
	restore := func() error { return RestoreBufferedDistribution(t.Context(), s, env, m) }
	m.Conversation = proto.String("mixed")
	if restore() == nil || s.writes != 0 {
		t.Fatal("mixed content accepted")
	}
	m.Conversation = nil
	s.fail = true
	if restore() == nil {
		t.Fatal("missing write accepted")
	}
	s.fail = false
	if err := restore(); err != nil || len(s.data) == 0 {
		t.Fatal("restore failed", err)
	}
	if restore() == nil || s.writes != 1 {
		t.Fatal("existing session overwritten")
	}

	env.Info.ID = "mixed"
	secrets := &secretFixture{}
	d := &store.Device{SenderKeys: s, MsgSecrets: secrets}
	m.MessageContextInfo = &waE2E.MessageContextInfo{MessageSecret: bytes.Repeat([]byte{4}, 32)}
	m.Conversation = proto.String("text")
	finish := func() error { return FinishBufferedGroupText(t.Context(), d, env, m) }
	if txt := BufferedGroupText(env, m); txt == nil || txt.GetConversation() != "text" || txt.SenderKeyDistributionMessage != nil || m.SenderKeyDistributionMessage == nil {
		t.Fatal("wrong projection")
	}
	m.ProtocolMessage = &waE2E.ProtocolMessage{}
	if finish() == nil {
		t.Fatal("protocol accepted")
	}
	m.ProtocolMessage = nil
	wire[7] ^= 1
	if finish() == nil || secrets.writes != 0 {
		t.Fatal("different chain accepted")
	}
	wire[7] ^= 1
	if finish() != nil || finish() != nil || secrets.writes != 1 || s.writes != 1 {
		t.Fatal("not idempotent")
	}
	m.MessageContextInfo.MessageSecret[0]++
	if finish() == nil || secrets.writes != 1 {
		t.Fatal("conflicting secret accepted")
	}
}

type secretFixture struct {
	store.MsgSecretStore
	secret []byte
	writes int
}

func (s *secretFixture) GetMessageSecret(context.Context, types.JID, types.JID, types.MessageID) ([]byte, types.JID, error) {
	return s.secret, types.EmptyJID, nil
}
func (s *secretFixture) PutMessageSecret(_ context.Context, _, _ types.JID, _ types.MessageID, b []byte) error {
	s.writes++
	s.secret = bytes.Clone(b)
	return nil
}
