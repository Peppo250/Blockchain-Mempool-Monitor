// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title AlertManager
/// @notice On-chain audit trail of suspicious-transaction alerts plus a ban list.
///         - `owner` (intended: the MultiSigWallet) controls bans and the reporter set.
///         - `reporters` (intended: the monitoring backend's hot key) may only append alerts,
///           so a compromised backend key can pollute the log but can never ban anyone.
contract AlertManager {
    address public owner;
    mapping(address => bool) public banned;
    mapping(address => bool) public reporters;

    struct Alert {
        bytes32 txHash;
        address who;
        string reason;
        uint256 score; // scaled by 10000 (0..10000)
        uint256 timestamp;
        string evidenceIpfs; // optional IPFS CID or other pointer
    }

    Alert[] public alerts;

    event Banned(address indexed who, address indexed by, uint256 timestamp);
    event Unbanned(address indexed who, address indexed by, uint256 timestamp);
    event AlertRaised(
        uint256 indexed id,
        bytes32 indexed txHash,
        address indexed who,
        string reason,
        uint256 score,
        uint256 timestamp,
        string evidenceIpfs
    );
    event ReporterSet(address indexed reporter, bool allowed);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    uint256 public constant SCORE_SCALE = 10000;

    modifier onlyOwner() {
        require(msg.sender == owner, "only owner");
        _;
    }

    modifier onlyReporter() {
        require(reporters[msg.sender] || msg.sender == owner, "only reporter");
        _;
    }

    constructor(address _owner) {
        require(_owner != address(0), "owner zero");
        owner = _owner;
        emit OwnershipTransferred(address(0), _owner);
    }

    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "owner zero");
        emit OwnershipTransferred(owner, newOwner);
        owner = newOwner;
    }

    function setReporter(address reporter, bool allowed) external onlyOwner {
        require(reporter != address(0), "reporter zero");
        reporters[reporter] = allowed;
        emit ReporterSet(reporter, allowed);
    }

    function ban(address who) external onlyOwner {
        require(who != address(0), "who zero");
        require(!banned[who], "already banned");
        banned[who] = true;
        emit Banned(who, msg.sender, block.timestamp);
    }

    function unban(address who) external onlyOwner {
        require(banned[who], "not banned");
        banned[who] = false;
        emit Unbanned(who, msg.sender, block.timestamp);
    }

    /// @notice Append an alert to the audit trail.
    function recordAlert(
        bytes32 txHash,
        address who,
        string calldata reason,
        uint256 scoreScaled,
        string calldata ipfs
    ) external onlyReporter returns (uint256 id) {
        require(scoreScaled <= SCORE_SCALE, "score out of range");
        require(bytes(reason).length <= 256, "reason too long");
        id = alerts.length;
        alerts.push(
            Alert({
                txHash: txHash,
                who: who,
                reason: reason,
                score: scoreScaled,
                timestamp: block.timestamp,
                evidenceIpfs: ipfs
            })
        );
        emit AlertRaised(id, txHash, who, reason, scoreScaled, block.timestamp, ipfs);
    }

    function alertsCount() external view returns (uint256) {
        return alerts.length;
    }
}
