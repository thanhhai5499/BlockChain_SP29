// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IAgentRegistry {
    function isActive(address agent) external view returns (bool);
}

/// @title ThreatReport -- agents report indicators of compromise and vote on them
/// @notice Week 3 lab. A report becomes Confirmed (or Rejected) once `quorum`
///         distinct active agents other than the reporter agree.
contract ThreatReport {
    // [reportBegin]
    enum State { None, Open, Confirmed, Rejected }

    struct Report {
        address reporter;
        bytes32 evidenceHash;   // hash of the evidence bundle kept off-chain
        string indicator;       // e.g. an IP address or domain
        uint8 severity;         // 1 (low) .. 5 (critical)
        uint16 confirmations;
        uint16 rejections;
        State state;
    }

    IAgentRegistry public immutable registry;
    uint16 public immutable quorum;
    uint256 public reportCount;
    mapping(uint256 => Report) public reports;
    mapping(uint256 => mapping(address => bool)) public hasVoted;

    event ThreatReported(uint256 indexed id, address indexed reporter, string indicator,
                         uint8 severity, bytes32 evidenceHash);
    event Voted(uint256 indexed id, address indexed voter, bool confirm);
    event ThreatConfirmed(uint256 indexed id, string indicator, uint8 severity);
    event ThreatRejected(uint256 indexed id, string indicator);
    // [reportEnd]

    modifier onlyActiveAgent() {
        require(registry.isActive(msg.sender), "not an active agent");
        _;
    }

    constructor(IAgentRegistry registry_, uint16 quorum_) {
        require(quorum_ > 0, "quorum");
        registry = registry_;
        quorum = quorum_;
    }

    // [voteBegin]
    function report(string calldata indicator, uint8 severity, bytes32 evidenceHash)
        external onlyActiveAgent returns (uint256 id)
    {
        require(severity >= 1 && severity <= 5, "severity");
        id = ++reportCount;
        reports[id] = Report(msg.sender, evidenceHash, indicator, severity, 0, 0, State.Open);
        emit ThreatReported(id, msg.sender, indicator, severity, evidenceHash);
    }

    function vote(uint256 id, bool confirm) external onlyActiveAgent {
        Report storage r = reports[id];
        require(r.state == State.Open, "not open");
        require(msg.sender != r.reporter, "reporter cannot vote");
        require(!hasVoted[id][msg.sender], "already voted");
        hasVoted[id][msg.sender] = true;
        emit Voted(id, msg.sender, confirm);

        if (confirm && ++r.confirmations >= quorum) {
            r.state = State.Confirmed;
            emit ThreatConfirmed(id, r.indicator, r.severity);
        } else if (!confirm && ++r.rejections >= quorum) {
            r.state = State.Rejected;
            emit ThreatRejected(id, r.indicator);
        }
    }
    // [voteEnd]
}
