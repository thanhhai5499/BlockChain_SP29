// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IAgentRegistry {
    function isActive(address agent) external view returns (bool);
}

/// @title ResponsePlaybook -- maps confirmed alerts to bounded response actions
/// @notice Week 6 lab. Only the AlertConsensus contract can request an action;
///         an active responder agent executes it off-chain and reports back.
contract ResponsePlaybook {
    // [playbookBegin]
    enum Action { None, Monitor, RateLimit, BlockIP }
    enum State { None, Requested, Executed }

    struct Request {
        Action action;
        string target;
        State state;
        address executor;
        bytes32 resultHash;
    }

    address public immutable consensus;
    IAgentRegistry public immutable registry;
    mapping(uint256 => Request) public requests;

    event ActionRequested(uint256 indexed alertId, Action action, string target);
    event ActionExecuted(uint256 indexed alertId, address indexed executor, bytes32 resultHash);

    constructor(IAgentRegistry registry_, address consensus_) {
        registry = registry_;
        consensus = consensus_;
    }

    /// Severity decides how strong the response may be: verification scales with impact.
    function trigger(uint256 alertId, string calldata indicator, uint8 severity) external {
        require(msg.sender == consensus, "only AlertConsensus");
        require(requests[alertId].state == State.None, "already requested");
        Action a = severity >= 4 ? Action.BlockIP : (severity >= 2 ? Action.RateLimit : Action.Monitor);
        requests[alertId] = Request(a, indicator, State.Requested, address(0), 0);
        emit ActionRequested(alertId, a, indicator);
    }

    function reportExecuted(uint256 alertId, bytes32 resultHash) external {
        require(registry.isActive(msg.sender), "not an active agent");
        Request storage r = requests[alertId];
        require(r.state == State.Requested, "nothing to execute");
        (r.state, r.executor, r.resultHash) = (State.Executed, msg.sender, resultHash);
        emit ActionExecuted(alertId, msg.sender, resultHash);
    }
    // [playbookEnd]
}
