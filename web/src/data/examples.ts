export const GO_EXAMPLE = `package main

import (
\t"crypto"
\t"crypto/ecdh"
\t"crypto/rand"
\t"crypto/rsa"
\t"crypto/sha256"
)

func signWithRSA(key *rsa.PrivateKey, msg []byte) ([]byte, error) {
\tdigest := sha256.Sum256(msg)
\treturn rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest[:], nil)
}

func agreeWithECDH(key *ecdh.PrivateKey) ([]byte, error) {
\treturn key.ECDH(key.PublicKey())
}
`;

export const SOLIDITY_EXAMPLE = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract ExampleVault {
    address constant BN254_ADD = 0x06;

    function recoverSigner(
        bytes32 digest,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external pure returns (address) {
        return ecrecover(digest, v, r, s);
    }

    function addPoints(bytes memory input) external returns (bool) {
        (bool ok, ) = BN254_ADD.call(input);
        return ok;
    }
}
`;
