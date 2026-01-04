// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract MultiSigWallet {
    event SubmitTx(uint indexed txId, address indexed to, uint value, bytes data);
    event ConfirmTx(address indexed owner, uint indexed txId);
    event Revoke(address indexed owner, uint indexed txId);
    event ExecuteTx(uint indexed txId, address indexed executor, bytes returnData);

    address[] public owners;
    mapping(address => bool) public isOwner;
    uint public required;

    struct Transaction {
        address to;
        uint value;
        bytes data;
        bool executed;
        uint numConfirmations;
    }

    Transaction[] public transactions;
    mapping(uint => mapping(address => bool)) public confirmations;

    modifier onlyOwner() { require(isOwner[msg.sender], "not owner"); _; }

    constructor(address[] memory _owners, uint _required) {
        require(_owners.length > 0, "owners required");
        require(_required > 0 && _required <= _owners.length, "invalid required");
        for (uint i=0;i<_owners.length;i++){
            address o = _owners[i];
            require(o != address(0), "invalid owner");
            require(!isOwner[o], "owner duplicate");
            isOwner[o] = true;
            owners.push(o);
        }
        required = _required;
    }

    receive() external payable {}

    function submitTransaction(address _to, uint _value, bytes calldata _data) external onlyOwner returns (uint) {
        transactions.push(Transaction({ to: _to, value: _value, data: _data, executed: false, numConfirmations: 0 }));
        uint txId = transactions.length - 1;
        emit SubmitTx(txId, _to, _value, _data);
        return txId;
    }

    function confirmTransaction(uint txId) external onlyOwner {
        require(txId < transactions.length, "tx not exist");
        require(!confirmations[txId][msg.sender], "already confirmed");
        confirmations[txId][msg.sender] = true;
        transactions[txId].numConfirmations += 1;
        emit ConfirmTx(msg.sender, txId);
    }

    function executeTransaction(uint txId) external onlyOwner {
        Transaction storage t = transactions[txId];
        require(!t.executed, "already executed");
        require(t.numConfirmations >= required, "not enough confirmations");
        t.executed = true;
        (bool success, bytes memory ret) = t.to.call{ value: t.value }(t.data);
        require(success, "tx failed");
        emit ExecuteTx(txId, msg.sender, ret);
    }

    function revokeConfirmation(uint txId) external onlyOwner {
        require(confirmations[txId][msg.sender], "not confirmed");
        confirmations[txId][msg.sender] = false;
        transactions[txId].numConfirmations -= 1;
        emit Revoke(msg.sender, txId);
    }

    function getTransactionCount() external view returns (uint) { return transactions.length; }
}
