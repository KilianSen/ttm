package main

// Public half of the TTM release signing key (hybrid). Updates are installed only
// if SHA256SUMS carries valid signatures from BOTH keys. The private half exists
// only as the TTM_SIGNING_SEED secret of the release workflow (tools/sign).
const (
	releaseSigContext = "ttm-release-v1"
	releaseKeyEd25519 = ""
	releaseKeyMLDSA65 = ""
)
