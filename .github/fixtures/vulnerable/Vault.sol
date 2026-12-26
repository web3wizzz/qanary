contract Vault {
    function recover(address signer) public pure returns (bool) {
        return ecrecover(bytes32(0), 0, bytes32(0), bytes32(0)) == signer;
    }
}
