// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package whatsmeow

import (
	"context"
	"crypto/hmac"
	"errors"
	"go.mau.fi/libsignal/protocol"

	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/store"
	"go.mau.fi/whatsmeow/types"
	"google.golang.org/protobuf/proto"
)

// IsBufferedDistribution recognizes only an unwrapped, standalone group setup
// child. Application content and unknown fields must not be acknowledged as setup.
func IsBufferedDistribution(env EventBufferEnvelope, m *waE2E.Message) bool {
	i := env.Info
	k := m.GetSenderKeyDistributionMessage()
	if k == nil || (env.Type != "pkmsg" && env.Type != "msg") || i.Edit != "" || i.Sender.IsEmpty() {
		return false
	}
	if !i.IsGroup || (i.Chat.Server != types.GroupServer && i.Chat != types.StatusBroadcastJID) || k.GetGroupID() != i.Chat.String() {
		return false
	}
	if len(k.GetAxolotlSenderKeyDistributionMessage()) == 0 || len(k.ProtoReflect().GetUnknown()) != 0 {
		return false
	}
	want := &waE2E.Message{SenderKeyDistributionMessage: k}
	if c := m.MessageContextInfo; c != nil {
		want.MessageContextInfo = &waE2E.MessageContextInfo{DeviceListMetadata: c.DeviceListMetadata, DeviceListMetadataVersion: c.DeviceListMetadataVersion}
	}
	return proto.Equal(m, want)
}

var ErrBufferedDistribution = errors.New("could not safely finish buffered distribution")

// RestoreBufferedDistribution finishes an interrupted SDK setup without a
// connection. The caller must hold exclusive device ownership and pass the
// same transaction used to acknowledge the authenticated buffered child.
// Roll back on any error. Never use this to update an existing session.
func RestoreBufferedDistribution(ctx context.Context, keys store.SenderKeyStore, env EventBufferEnvelope, raw *waE2E.Message) error {
	if keys == nil || !IsBufferedDistribution(env, raw) {
		return ErrBufferedDistribution
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	isolated := &restoreSenderStore{SenderKeyStore: keys}
	cli := NewClient(&store.Device{SenderKeys: isolated}, nil)
	if !cli.processProtocolParts(ctx, &env.Info, raw) || !isolated.written {
		return ErrBufferedDistribution
	}
	return ctx.Err()
}

type restoreSenderStore struct {
	store.SenderKeyStore
	written bool
}

func (s *restoreSenderStore) PutSenderKey(ctx context.Context, chat, sender string, data []byte) error {
	old, err := s.GetSenderKey(ctx, chat, sender)
	if err != nil || old != nil || s.written {
		return ErrBufferedDistribution
	}
	if err = s.SenderKeyStore.PutSenderKey(ctx, chat, sender, data); err != nil {
		return err
	}
	s.written = true
	return nil
}

// BufferedGroupText returns an independent application message for ordinary
// admission only after SDK completion. Never treat the result as setup-only.
func BufferedGroupText(env EventBufferEnvelope, raw *waE2E.Message) *waE2E.Message {
	if env.Version != 2 || env.Info.Chat.Server != types.GroupServer || env.Info.ID == "" || env.Info.Category == "peer" || len(raw.GetMessageContextInfo().GetMessageSecret()) != 32 {
		return nil
	}
	if !((raw.GetConversation() != "" && raw.ExtendedTextMessage == nil) || (raw.Conversation == nil && raw.GetExtendedTextMessage().GetText() != "")) {
		return nil
	}
	setup := proto.CloneOf(raw)
	setup.Conversation = nil
	setup.ExtendedTextMessage = nil
	setup.MessageContextInfo.MessageSecret = nil
	if !IsBufferedDistribution(env, setup) {
		return nil
	}
	text := proto.CloneOf(raw)
	text.SenderKeyDistributionMessage = nil
	return text
}

// FinishBufferedGroupText repairs an interrupted protocol handler offline under
// exclusive ownership, in the caller's marker transaction. Require an exact
// existing session match; never install, advance or rewind sender keys.
func FinishBufferedGroupText(ctx context.Context, d *store.Device, env EventBufferEnvelope, raw *waE2E.Message) error {
	if d == nil || d.SenderKeys == nil || d.MsgSecrets == nil || BufferedGroupText(env, raw) == nil {
		return ErrBufferedDistribution
	}
	i := env.Info
	from := i.Sender
	if from.Server == types.DefaultUserServer && i.SenderAlt.Server == types.HiddenUserServer {
		from = i.SenderAlt
	}
	msg, err := protocol.NewSenderKeyDistributionMessageFromBytes(raw.SenderKeyDistributionMessage.AxolotlSenderKeyDistributionMessage, pbSerializer.SenderKeyDistributionMessage)
	if err != nil {
		return ErrBufferedDistribution
	}
	key, err := d.LoadSenderKey(ctx, protocol.NewSenderKeyName(i.Chat.String(), from.SignalAddress()))
	if err != nil {
		return ErrBufferedDistribution
	}
	state, err := key.GetSenderKeyStateByID(msg.ID())
	if err != nil || state == nil || state.SigningKey().PublicKey().PublicKey() != msg.SignatureKey().PublicKey() || state.SenderChainKey().Iteration() != msg.Iteration() || !hmac.Equal(state.SenderChainKey().Seed(), msg.ChainKey()) {
		return ErrBufferedDistribution
	}
	want := raw.MessageContextInfo.MessageSecret
	read := func() ([]byte, error) {
		secret, _, err := d.MsgSecrets.GetMessageSecret(ctx, i.Chat, i.Sender, i.ID)
		return secret, err
	}
	got, err := read()
	if err == nil && got == nil {
		if err = d.MsgSecrets.PutMessageSecret(ctx, i.Chat, i.Sender, i.ID, want); err != nil {
			return err
		}
		got, err = read()
	}
	if err != nil || !hmac.Equal(got, want) {
		return ErrBufferedDistribution
	}
	return ctx.Err()
}
