// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title MultiSigWallet
/// @notice Minimal M-of-N multisig. Owners submit, confirm and execute arbitrary calls.
///         Used as the owner of AlertManager so that bans require multiple human sign-offs.
contract MultiSigWallet {
    event Deposit(address indexed sender, uint256 amount);
    event SubmitTx(uint256 indexed txId, address indexed owner, address indexed to, uint256 value, bytes data);
    event ConfirmTx(address indexed owner, uint256 indexed txId);
    event Revoke(address indexed owner, uint256 indexed txId);
    event ExecuteTx(uint256 indexed txId, address indexed executor, bytes returnData);

    error NotOwner();
    error TxNotFound();
    error AlreadyExecuted();
    error AlreadyConfirmed();
    error NotConfirmed();
    error InsufficientConfirmations(uint256 have, uint256 need);

    address[] public owners;
    mapping(address => bool) public isOwner;
    uint256 public immutable required;

    struct Transaction {
        address to;
        uint256 value;
        bytes data;
        bool executed;
        uint256 numConfirmations;
    }

    Transaction[] public transactions;
    mapping(uint256 => mapping(address => bool)) public confirmations;

    modifier onlyOwner() {
        if (!isOwner[msg.sender]) revert NotOwner();
        _;
    }

    modifier txExists(uint256 txId) {
        if (txId >= transactions.length) revert TxNotFound();
        _;
    }

    modifier notExecuted(uint256 txId) {
        if (transactions[txId].executed) revert AlreadyExecuted();
        _;
    }

    constructor(address[] memory _owners, uint256 _required) {
        require(_owners.length > 0, "owners required");
        require(_required > 0 && _required <= _owners.length, "invalid required");
        for (uint256 i = 0; i < _owners.length; i++) {
            address o = _owners[i];
            require(o != address(0), "invalid owner");
            require(!isOwner[o], "owner duplicate");
            isOwner[o] = true;
            owners.push(o);
        }
        required = _required;
    }

    receive() external payable {
        emit Deposit(msg.sender, msg.value);
    }

    function submitTransaction(address _to, uint256 _value, bytes calldata _data)
        external
        onlyOwner
        returns (uint256 txId)
    {
        require(_to != address(0), "to zero");
        transactions.push(Transaction({to: _to, value: _value, data: _data, executed: false, numConfirmations: 0}));
        txId = transactions.length - 1;
        emit SubmitTx(txId, msg.sender, _to, _value, _data);
    }

    function confirmTransaction(uint256 txId) external onlyOwner txExists(txId) notExecuted(txId) {
        if (confirmations[txId][msg.sender]) revert AlreadyConfirmed();
        confirmations[txId][msg.sender] = true;
        transactions[txId].numConfirmations += 1;
        emit ConfirmTx(msg.sender, txId);
    }

    function executeTransaction(uint256 txId) external onlyOwner txExists(txId) notExecuted(txId) {
        Transaction storage t = transactions[txId];
        if (t.numConfirmations < required) revert InsufficientConfirmations(t.numConfirmations, required);
        t.executed = true; // effects before interaction (reentrancy-safe)
        (bool success, bytes memory ret) = t.to.call{value: t.value}(t.data);
        if (!success) {
            // bubble up the callee's revert reason
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
        emit ExecuteTx(txId, msg.sender, ret);
    }

    function revokeConfirmation(uint256 txId) external onlyOwner txExists(txId) notExecuted(txId) {
        if (!confirmations[txId][msg.sender]) revert NotConfirmed();
        confirmations[txId][msg.sender] = false;
        transactions[txId].numConfirmations -= 1;
        emit Revoke(msg.sender, txId);
    }

    function getOwners() external view returns (address[] memory) {
        return owners;
    }

    function getTransactionCount() external view returns (uint256) {
        return transactions.length;
    }

    function getTransaction(uint256 txId)
        external
        view
        txExists(txId)
        returns (address to, uint256 value, bytes memory data, bool executed, uint256 numConfirmations)
    {
        Transaction storage t = transactions[txId];
        return (t.to, t.value, t.data, t.executed, t.numConfirmations);
    }
}
