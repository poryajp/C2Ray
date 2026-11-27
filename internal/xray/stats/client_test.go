package stats

import (
	"context"
	"net"
	"testing"

	"google.golang.org/grpc"
)

func TestWireEncodeDecodeAndGRPCQueryStats(t *testing.T) {
	reqBytes := EncodeQueryStatsRequest("outbound>>>", true)
	pat, reset, err := DecodeQueryStatsRequest(reqBytes)
	if err != nil {
		t.Fatalf("DecodeQueryStatsRequest failed: %v", err)
	}
	if pat != "outbound>>>" || !reset {
		t.Fatalf("unexpected request decode: pat=%q reset=%v", pat, reset)
	}

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer lis.Close()

	srv := grpc.NewServer(grpc.ForceServerCodec(rawProtoCodec{}))
	srv.RegisterService(&grpc.ServiceDesc{
		ServiceName: "xray.app.stats.command.StatsService",
		HandlerType: (*any)(nil),
		Methods: []grpc.MethodDesc{
			{
				MethodName: "QueryStats",
				Handler: func(_ any, ctx context.Context, dec func(any) error, _ grpc.UnaryServerInterceptor) (any, error) {
					var req rawMessage
					if err := dec(&req); err != nil {
						return nil, err
					}
					_, _, err := DecodeQueryStatsRequest(req.data)
					if err != nil {
						return nil, err
					}
					respBytes := EncodeQueryStatsResponse([]StatItem{
						{Name: "outbound>>>proxy>>>traffic>>>uplink", Value: 12345},
						{Name: "outbound>>>proxy>>>traffic>>>downlink", Value: 67890},
						{Name: "inbound>>>api-in>>>traffic>>>uplink", Value: 999},
					})
					return &rawMessage{data: respBytes}, nil
				},
			},
		},
	}, struct{}{})

	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	delta, err := QueryTraffic(context.Background(), lis.Addr().String(), true)
	if err != nil {
		t.Fatalf("QueryTraffic failed: %v", err)
	}
	if delta.Uplink != 12345 || delta.Downlink != 67890 {
		t.Fatalf("unexpected delta: %+v", delta)
	}
}
