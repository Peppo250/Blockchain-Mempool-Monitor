// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract AlertManager {
    address public owner; // set to multisig wallet address
    mapping(address => bool) public banned;

    struct Alert {
        bytes32 txHash;
        address who;
        string reason;
        uint256 score; // scaled by 10000 (for decimals)
        uint256 timestamp;
        string evidenceIpfs; // optional IPFS hash or pointer
    }

    Alert[] public alerts;

    event Banned(address indexed who, address indexed by, uint256 timestamp);
    event Unbanned(address indexed who, address indexed by, uint256 timestamp);
    event AlertRaised(bytes32 indexed txHash, address indexed who, string reason, uint256 score, uint256 timestamp, string evidenceIpfs);

    modifier onlyOwner() {
        require(msg.sender == owner, "only owner");
        _;
    }

    constructor(address _owner) {
        require(_owner != address(0), "owner zero");
        owner = _owner;
    }

    function ban(address who) external onlyOwner {
        banned[who] = true;
        emit Banned(who, msg.sender, block.timestamp);
    }

    function unban(address who) external onlyOwner {
        banned[who] = false;
        emit Unbanned(who, msg.sender, block.timestamp);
    }

    // record audit trail entry (owner-controlled)
    function recordAlert(bytes32 txHash, address who, string calldata reason, uint256 scoreScaled, string calldata ipfs) external onlyOwner {
        alerts.push(Alert({ txHash: txHash, who: who, reason: reason, score: scoreScaled, timestamp: block.timestamp, evidenceIpfs: ipfs }));
        emit AlertRaised(txHash, who, reason, scoreScaled, block.timestamp, ipfs);
    }

    // helper view
    function alertsCount() external view returns (uint) { return alerts.length; }
}
