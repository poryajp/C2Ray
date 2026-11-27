package stats

import (
	"context"
	"fmt"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protowire"
)

const queryStatsMethod = "/xray.app.stats.command.StatsService/QueryStats"

// TrafficDelta represents uplink and downlink byte counters from Xray StatsService.
type TrafficDelta struct {
	Uplink   int64 `json:"uplink"`
	Downlink int64 `json:"downlink"`
}

// StatItem represents a single stat key/value returned by Xray.
type StatItem struct {
	Name  string
	Value int64
}

type rawMessage struct {
	data []byte
}

type rawProtoCodec struct{}

func (rawProtoCodec) Marshal(v any) ([]byte, error) {
	msg, ok := v.(*rawMessage)
	if !ok {
		return nil, fmt.Errorf("rawProtoCodec: expected *rawMessage, got %T", v)
	}
	return msg.data, nil
}

func (rawProtoCodec) Unmarshal(data []byte, v any) error {
	msg, ok := v.(*rawMessage)
	if !ok {
		return fmt.Errorf("rawProtoCodec: expected *rawMessage, got %T", v)
	}
	msg.data = append(msg.data[:0], data...)
	return nil
}

func (rawProtoCodec) Name() string {
	return "proto"
}

// EncodeQueryStatsRequest encodes xray.app.stats.command.QueryStatsRequest { string pattern = 1; bool reset = 2; }.
func EncodeQueryStatsRequest(pattern string, reset bool) []byte {
	var b []byte
	if pattern != "" {
		b = protowire.AppendTag(b, 1, protowire.BytesType)
		b = protowire.AppendString(b, pattern)
	}
	if reset {
		b = protowire.AppendTag(b, 2, protowire.VarintType)
		b = protowire.AppendVarint(b, 1)
	}
	return b
}

// DecodeQueryStatsRequest decodes a QueryStatsRequest wire payload.
func DecodeQueryStatsRequest(b []byte) (pattern string, reset bool, err error) {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return "", false, protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 1:
			if typ != protowire.BytesType {
				return "", false, fmt.Errorf("unexpected wire type %d for pattern", typ)
			}
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return "", false, protowire.ParseError(m)
			}
			pattern = s
			b = b[m:]
		case 2:
			if typ != protowire.VarintType {
				return "", false, fmt.Errorf("unexpected wire type %d for reset", typ)
			}
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return "", false, protowire.ParseError(m)
			}
			reset = v != 0
			b = b[m:]
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return "", false, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return pattern, reset, nil
}

// EncodeQueryStatsResponse encodes QueryStatsResponse { repeated Stat stat = 1; }.
func EncodeQueryStatsResponse(items []StatItem) []byte {
	var b []byte
	for _, it := range items {
		var statBuf []byte
		if it.Name != "" {
			statBuf = protowire.AppendTag(statBuf, 1, protowire.BytesType)
			statBuf = protowire.AppendString(statBuf, it.Name)
		}
		if it.Value != 0 {
			statBuf = protowire.AppendTag(statBuf, 2, protowire.VarintType)
			statBuf = protowire.AppendVarint(statBuf, uint64(it.Value))
		}
		b = protowire.AppendTag(b, 1, protowire.BytesType)
		b = protowire.AppendBytes(b, statBuf)
	}
	return b
}

// DecodeQueryStatsResponse decodes QueryStatsResponse wire payload into StatItems.
func DecodeQueryStatsResponse(b []byte) ([]StatItem, error) {
	var items []StatItem
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		if num == 1 && typ == protowire.BytesType {
			sub, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
			it, err := decodeStatItem(sub)
			if err != nil {
				return nil, err
			}
			items = append(items, it)
		} else {
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return nil, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return items, nil
}

func decodeStatItem(b []byte) (StatItem, error) {
	var it StatItem
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return it, protowire.ParseError(n)
		}
		b = b[n:]
		switch num {
		case 1:
			s, m := protowire.ConsumeString(b)
			if m < 0 {
				return it, protowire.ParseError(m)
			}
			it.Name = s
			b = b[m:]
		case 2:
			v, m := protowire.ConsumeVarint(b)
			if m < 0 {
				return it, protowire.ParseError(m)
			}
			it.Value = int64(v)
			b = b[m:]
		default:
			m := protowire.ConsumeFieldValue(num, typ, b)
			if m < 0 {
				return it, protowire.ParseError(m)
			}
			b = b[m:]
		}
	}
	return it, nil
}

// QueryTraffic connects to Xray's gRPC StatsService and returns proxy traffic counters.
func QueryTraffic(ctx context.Context, addr string, reset bool) (TrafficDelta, error) {
	var delta TrafficDelta

	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	conn, err := grpc.NewClient(
		addr,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.ForceCodec(rawProtoCodec{})),
	)
	if err != nil {
		return delta, fmt.Errorf("dial xray stats %s: %w", addr, err)
	}
	defer conn.Close()

	req := &rawMessage{data: EncodeQueryStatsRequest("", reset)}
	resp := &rawMessage{}
	if err := conn.Invoke(dialCtx, queryStatsMethod, req, resp); err != nil {
		return delta, fmt.Errorf("invoke QueryStats: %w", err)
	}

	items, err := DecodeQueryStatsResponse(resp.data)
	if err != nil {
		return delta, fmt.Errorf("decode QueryStatsResponse: %w", err)
	}

	var outUp, outDown, inUp, inDown int64
	for _, it := range items {
		switch {
		case (strings.HasPrefix(it.Name, "outbound>>>proxy>>>") ||
			strings.HasPrefix(it.Name, "outbound>>>proxy-") ||
			strings.HasPrefix(it.Name, "outbound>>>pinned-")) &&
			strings.HasSuffix(it.Name, ">>>traffic>>>uplink"):
			outUp += it.Value
		case (strings.HasPrefix(it.Name, "outbound>>>proxy>>>") ||
			strings.HasPrefix(it.Name, "outbound>>>proxy-") ||
			strings.HasPrefix(it.Name, "outbound>>>pinned-")) &&
			strings.HasSuffix(it.Name, ">>>traffic>>>downlink"):
			outDown += it.Value
		case (strings.HasPrefix(it.Name, "inbound>>>socks-in>>>") ||
			strings.HasPrefix(it.Name, "inbound>>>http-in>>>") ||
			strings.HasPrefix(it.Name, "inbound>>>tun-in>>>") ||
			strings.HasPrefix(it.Name, "inbound>>>extra-in-")) &&
			strings.HasSuffix(it.Name, ">>>traffic>>>uplink"):
			inUp += it.Value
		case (strings.HasPrefix(it.Name, "inbound>>>socks-in>>>") ||
			strings.HasPrefix(it.Name, "inbound>>>http-in>>>") ||
			strings.HasPrefix(it.Name, "inbound>>>tun-in>>>") ||
			strings.HasPrefix(it.Name, "inbound>>>extra-in-")) &&
			strings.HasSuffix(it.Name, ">>>traffic>>>downlink"):
			inDown += it.Value
		}
	}

	if outUp > 0 || outDown > 0 {
		delta.Uplink = outUp
		delta.Downlink = outDown
	} else {
		delta.Uplink = inUp
		delta.Downlink = inDown
	}
	return delta, nil
}
