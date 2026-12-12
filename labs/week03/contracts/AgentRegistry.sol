// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title AgentRegistry -- on-chain identity, role and stake of AI security agents
/// @notice Week 3 lab. Agents self-register with a stake; a registrar (later:
///         a governance contract, SP36) activates or suspends them.
contract AgentRegistry {
    // [typesBegin]
    enum Role { None, Sentinel, Analyst, Validator, Responder, Auditor }
    enum Status { None, Pending, Active, Suspended, Exited }

    struct Agent {
        Role role;
        Status status;
        uint256 stake;
        string metadataURI;      // DID document / model card URI
        uint64 registeredAt;
    }

    uint256 public constant MIN_STAKE = 1 ether;
    address public immutable registrar;
    mapping(address => Agent) public agents;
    address[] public agentList;

    event AgentRegistered(address indexed agent, Role role, string metadataURI);
    event AgentStatusChanged(address indexed agent, Status status);

    error NotRegistrar();
    error InvalidState();
    error InsufficientStake();
    modifier onlyRegistrar() {
        if (msg.sender != registrar) revert NotRegistrar();
        _;
    }

    constructor() {
        registrar = msg.sender;
    }
    // [typesEnd]

    // [logicBegin]
    function register(Role role, string calldata metadataURI) external payable {
        if (agents[msg.sender].status != Status.None || role == Role.None) revert InvalidState();
        if (msg.value < MIN_STAKE) revert InsufficientStake();
        agents[msg.sender] = Agent(role, Status.Pending, msg.value, metadataURI, uint64(block.timestamp));
        agentList.push(msg.sender);
        emit AgentRegistered(msg.sender, role, metadataURI);
    }

    function setStatus(address agent, Status status) external onlyRegistrar {
        Status current = agents[agent].status;
        if (current == Status.None || current == Status.Exited) revert InvalidState();
        if (status != Status.Active && status != Status.Suspended) revert InvalidState();
        agents[agent].status = status;
        emit AgentStatusChanged(agent, status);
    }
    // [logicEnd]

    function isActive(address agent) external view returns (bool) {
        return agents[agent].status == Status.Active;
    }

    // [exitBegin]
    /// @notice Leave the network and recover the stake.
    ///         Checks-Effects-Interactions: state is updated BEFORE the external call.
    function exit() external {
        Agent storage a = agents[msg.sender];
        if (a.status != Status.Active && a.status != Status.Pending) revert InvalidState();
        uint256 amount = a.stake;
        a.stake = 0;                                   // effects first ...
        a.status = Status.Exited;
        emit AgentStatusChanged(msg.sender, Status.Exited);
        (bool ok, ) = payable(msg.sender).call{value: amount}("");   // ... interaction last
        require(ok, "refund failed");
    }
    // [exitEnd]

    function agentCount() external view returns (uint256) {
        return agentList.length;
    }
}
