package redact

import (
	"strings"
	"testing"
)

// F-114: [validators] and [validator_list_keys] skip the
// hex and base64 scanners because their own lines are public keys. A
// public key there is 52 base58 characters starting with "n" or 66 hex
// characters. A node private key (52 base58 starting with "p") or a
// 64-hex seed (wallet_propose master_seed_hex) is never one of them, and
// stayed on-chain under those stanzas while the same line under any
// other stanza moved.
func TestF114KeyShapesInPublicKeyStanzas(t *testing.T) {
	const nodePriv = "pnen77YEeUd4fFKG7iycBE9xBg5vS4mGCDfJr4Yq9JvvkkDABcbb"
	const seedHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	const seedHexUpper = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
	// [cluster_nodes] is left out: the whole stanza always goes to the
	// bundle, so it cannot show this gap.
	for _, st := range []string{"validators", "validator_list_keys"} {
		mustNotStay(t, st+"/node_private_key", "["+st+"]\n"+nodePriv+"\n", nodePriv, Options{})
		mustNotStay(t, st+"/seed_hex", "["+st+"]\n"+seedHex+"\n", seedHex, Options{})
		mustNotStay(t, st+"/seed_hex_upper", "["+st+"]\n"+seedHexUpper+"\n", seedHexUpper, Options{})
		mustNotStay(t, st+"/node_private_key_named", "["+st+"]\n"+nodePriv+" mynode\n", nodePriv, Options{})
	}
	// 64 hex is what an amendment id is: those stanzas keep it.
	for _, st := range []string{"amendments", "veto_amendments"} {
		mustStay(t, st+"/amendment_id", "["+st+"]\n"+strings.ToUpper(seedHex)+" fixSomething\n", Options{})
	}
}

// The fix must not start moving what those stanzas really hold.
func TestF114RealPublicKeysStay(t *testing.T) {
	const nodePub = "nHUeeJCSY2dM71oxM8Cgjouf5ekTuev2mwDpc374V6dvPGENz1yk"
	const listKey = "ED2677ABFFD1B33AC6FBC3062B71F1E8397C1505E1C42C64D11AD1B28FF73F4734"
	const secpKey = "0388935426E0D08083314842EDFBB2D517BD47699F9A4527318A8E10468C97C052"
	mustStay(t, "validators/node_public", "[validators]\n"+nodePub+"\n", Options{})
	mustStay(t, "validators/node_public_named", "[validators]\n"+nodePub+" RL1\n", Options{})
	mustStay(t, "validator_list_keys/ed25519", "[validator_list_keys]\n"+listKey+"\n", Options{})
	mustStay(t, "validator_list_keys/secp256k1", "[validator_list_keys]\n"+secpKey+"\n", Options{})
	mustStay(t, "validator_list_keys/lower", "[validator_list_keys]\n"+strings.ToLower(listKey)+"\n", Options{})
}
