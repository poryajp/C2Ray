//go:build linux

package spoof

import (
	"fmt"
	"os/exec"
	"strconv"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

const (
	nftTableName = "c2ray_snispoof"
	nftChainName = "output"
	iptChainName = "C2RAY_SNISPOOF"
)

type firewallHandle struct {
	useNFT bool
	iptBin string
}

// CleanupStaleFirewall removes any leftover nftables table or iptables chain created by SNI-spoof.
func CleanupStaleFirewall() {
	cleanupNFTables()
	cleanupIPTables("iptables")
	cleanupIPTables("iptables-legacy")
}

func setupFirewall(queueNum uint16) (*firewallHandle, error) {
	CleanupStaleFirewall()

	if err := setupNFTables(queueNum); err == nil {
		return &firewallHandle{useNFT: true}, nil
	}

	for _, bin := range []string{"iptables", "iptables-legacy"} {
		if _, err := exec.LookPath(bin); err != nil {
			continue
		}
		if err := setupIPTables(bin, queueNum); err == nil {
			return &firewallHandle{iptBin: bin}, nil
		}
	}

	return nil, fmt.Errorf("failed to install NFQUEUE rule via nftables or iptables (ensure CAP_NET_ADMIN)")
}

func (fh *firewallHandle) Close() {
	if fh == nil {
		return
	}
	if fh.useNFT {
		cleanupNFTables()
		return
	}
	if fh.iptBin != "" {
		cleanupIPTables(fh.iptBin)
	}
}

func setupNFTables(queueNum uint16) error {
	c, err := nftables.New()
	if err != nil {
		return err
	}
	tbl := c.AddTable(&nftables.Table{
		Family: nftables.TableFamilyIPv4,
		Name:   nftTableName,
	})
	polAccept := nftables.ChainPolicyAccept
	ch := c.AddChain(&nftables.Chain{
		Name:     nftChainName,
		Table:    tbl,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookOutput,
		Priority: nftables.ChainPriorityMangle,
		Policy:   &polAccept,
	})

	markBytes := binaryutil.NativeEndian.PutUint32(probeSpoofMarkBit)
	zeroBytes := binaryutil.NativeEndian.PutUint32(0)

	c.AddRule(&nftables.Rule{
		Table: tbl,
		Chain: ch,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
			&expr.Meta{Key: expr.MetaKeyMARK, Register: 1},
			&expr.Bitwise{
				SourceRegister: 1,
				DestRegister:   1,
				Len:            4,
				Mask:           markBytes,
				Xor:            zeroBytes,
			},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: markBytes},
			&expr.Queue{
				Num:  queueNum,
				Flag: expr.QueueFlagBypass,
			},
		},
	})

	return c.Flush()
}

func cleanupNFTables() {
	c, err := nftables.New()
	if err != nil {
		return
	}
	tables, err := c.ListTablesOfFamily(nftables.TableFamilyIPv4)
	if err != nil {
		return
	}
	for _, t := range tables {
		if t.Name == nftTableName {
			c.DelTable(t)
			_ = c.Flush()
			return
		}
	}
}

func setupIPTables(bin string, queueNum uint16) error {
	_ = exec.Command(bin, "-t", "mangle", "-N", iptChainName).Run()
	if out, err := exec.Command(bin, "-t", "mangle", "-F", iptChainName).CombinedOutput(); err != nil {
		return fmt.Errorf("%s -F %s: %v (%s)", bin, iptChainName, err, string(out))
	}
	qStr := strconv.Itoa(int(queueNum))
	if out, err := exec.Command(
		bin, "-t", "mangle", "-A", iptChainName,
		"-p", "tcp",
		"-m", "mark", "--mark", "0x4000/0x4000",
		"-j", "NFQUEUE", "--queue-num", qStr, "--queue-bypass",
	).CombinedOutput(); err != nil {
		return fmt.Errorf("%s -A %s: %v (%s)", bin, iptChainName, err, string(out))
	}
	if err := exec.Command(bin, "-t", "mangle", "-C", "OUTPUT", "-j", iptChainName).Run(); err != nil {
		if out, ierr := exec.Command(bin, "-t", "mangle", "-I", "OUTPUT", "1", "-j", iptChainName).CombinedOutput(); ierr != nil {
			return fmt.Errorf("%s -I OUTPUT: %v (%s)", bin, ierr, string(out))
		}
	}
	return nil
}

func cleanupIPTables(bin string) {
	if _, err := exec.LookPath(bin); err != nil {
		return
	}
	for i := 0; i < 8; i++ {
		if err := exec.Command(bin, "-t", "mangle", "-D", "OUTPUT", "-j", iptChainName).Run(); err != nil {
			break
		}
	}
	_ = exec.Command(bin, "-t", "mangle", "-F", iptChainName).Run()
	_ = exec.Command(bin, "-t", "mangle", "-X", iptChainName).Run()
}
