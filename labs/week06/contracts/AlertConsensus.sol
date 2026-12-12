// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IAgentRegistry {
    function isActive(address agent) external view returns (bool);
}

interface IResponsePlaybook {
    function trigger(uint256 alertId, string calldata indicator, uint8 severity) external;
}

/// @title AlertConsensus -- commit-reveal, reputation-weighted agent voting on alerts
/// @notice Week 6 lab. A sentinel opens an alert; analyst agents commit to a
///         hidden verdict, then reveal it; the reputation-weighted 2/3 majority
///         decides; reputations are updated; confirmed alerts trigger the playbook.
contract AlertConsensus {
    // [stateBegin]
    enum Status { None, Open, Confirmed, Rejected, Inconclusive }
    enum Vote { None, Malicious, Benign }

    struct Alert {
        address reporter;
        string indicator;
        uint8 severity;
        bytes32 evidenceHash;
        uint64 commitEnd;          // last block for commits
        uint64 revealEnd;          // last block for reveals
        uint256 maliciousWeight;
        uint256 benignWeight;
        Status status;
        address[] voters;
    }

    uint256 public constant INITIAL_REPUTATION = 100;
    uint256 public constant MAX_REPUTATION = 1000;
    uint256 public constant MAX_VOTERS = 32;     // bounds the loop in finalize()
    IAgentRegistry public immutable registry;
    address public immutable admin;
    uint64 public immutable commitBlocks;
    uint64 public immutable revealBlocks;
    IResponsePlaybook public playbook;
    uint256 public alertCount;
    mapping(uint256 => Alert) internal alerts;
    mapping(uint256 => mapping(address => bytes32)) public commitments;
    mapping(uint256 => mapping(address => Vote)) public revealed;
    mapping(address => uint256) internal rep;    // 0 = never set

    event AlertOpened(uint256 indexed id, address indexed reporter, string indicator,
                      uint8 severity, bytes32 evidenceHash, uint64 commitEnd, uint64 revealEnd);
    event Committed(uint256 indexed id, address indexed agent);
    event Revealed(uint256 indexed id, address indexed agent, Vote vote, uint256 weight);
    event AlertFinalized(uint256 indexed id, Status status, uint256 maliciousWeight, uint256 benignWeight);
    event ReputationChanged(address indexed agent, uint256 reputation);
    // [stateEnd]

    modifier onlyActiveAgent() {
        require(registry.isActive(msg.sender), "not an active agent");
        _;
    }

    constructor(IAgentRegistry registry_, uint64 commitBlocks_, uint64 revealBlocks_) {
        registry = registry_;
        admin = msg.sender;
        commitBlocks = commitBlocks_;
        revealBlocks = revealBlocks_;
    }

    function setPlaybook(IResponsePlaybook playbook_) external {
        require(msg.sender == admin && address(playbook) == address(0), "once, by admin");
        playbook = playbook_;
    }

    function reputation(address agent) public view returns (uint256) {
        return rep[agent] == 0 ? INITIAL_REPUTATION : rep[agent];
    }

    // [openBegin]
    function openAlert(string calldata indicator, uint8 severity, bytes32 evidenceHash)
        external onlyActiveAgent returns (uint256 id)
    {
        require(severity >= 1 && severity <= 5, "severity");
        id = ++alertCount;
        Alert storage a = alerts[id];
        (a.reporter, a.indicator, a.severity, a.evidenceHash) = (msg.sender, indicator, severity, evidenceHash);
        a.commitEnd = uint64(block.number) + commitBlocks;
        a.revealEnd = a.commitEnd + revealBlocks;
        a.status = Status.Open;
        emit AlertOpened(id, msg.sender, indicator, severity, evidenceHash, a.commitEnd, a.revealEnd);
    }

    /// @param commitment keccak256(abi.encodePacked(uint8(vote), salt, voterAddress))
    function commit(uint256 id, bytes32 commitment) external onlyActiveAgent {
        Alert storage a = alerts[id];
        require(a.status == Status.Open && block.number <= a.commitEnd, "commit phase over");
        require(msg.sender != a.reporter, "reporter cannot vote");
        require(commitments[id][msg.sender] == 0 && commitment != 0, "bad commitment");
        require(a.voters.length < MAX_VOTERS, "too many voters");
        commitments[id][msg.sender] = commitment;
        a.voters.push(msg.sender);
        emit Committed(id, msg.sender);
    }

    function reveal(uint256 id, Vote vote, bytes32 salt) external {
        Alert storage a = alerts[id];
        require(block.number > a.commitEnd && block.number <= a.revealEnd, "not reveal phase");
        require(vote != Vote.None && revealed[id][msg.sender] == Vote.None, "bad vote");
        require(keccak256(abi.encodePacked(uint8(vote), salt, msg.sender)) == commitments[id][msg.sender],
                "reveal does not match commitment");
        revealed[id][msg.sender] = vote;
        uint256 w = reputation(msg.sender);
        if (vote == Vote.Malicious) a.maliciousWeight += w; else a.benignWeight += w;
        emit Revealed(id, msg.sender, vote, w);
    }
    // [openEnd]

    // [finalizeBegin]
    function finalize(uint256 id) external {
        Alert storage a = alerts[id];
        require(a.status == Status.Open && block.number > a.revealEnd, "cannot finalize yet");
        uint256 total = a.maliciousWeight + a.benignWeight;
        Vote winner = Vote.None;
        if (total > 0 && a.maliciousWeight * 3 >= total * 2) {
            (a.status, winner) = (Status.Confirmed, Vote.Malicious);
        } else if (total > 0 && a.benignWeight * 3 >= total * 2) {
            (a.status, winner) = (Status.Rejected, Vote.Benign);
        } else {
            a.status = Status.Inconclusive;
        }
        for (uint256 i = 0; i < a.voters.length; i++) {
            address v = a.voters[i];
            Vote cast = revealed[id][v];
            if (cast == Vote.None) _adjust(v, -10);          // committed but never revealed
            else if (winner != Vote.None) _adjust(v, cast == winner ? int256(10) : int256(-20));
        }
        emit AlertFinalized(id, a.status, a.maliciousWeight, a.benignWeight);
        if (a.status == Status.Confirmed && address(playbook) != address(0)) {
            playbook.trigger(id, a.indicator, a.severity);
        }
    }

    function _adjust(address agent, int256 delta) internal {
        uint256 r = reputation(agent);
        if (delta < 0) r = r > uint256(-delta) ? r - uint256(-delta) : 1;
        else r = r + uint256(delta) > MAX_REPUTATION ? MAX_REPUTATION : r + uint256(delta);
        rep[agent] = r;
        emit ReputationChanged(agent, r);
    }
    // [finalizeEnd]

    function getAlert(uint256 id) external view returns (address reporter, string memory indicator,
        uint8 severity, Status status, uint256 maliciousWeight, uint256 benignWeight, uint64 commitEnd,
        uint64 revealEnd)
    {
        Alert storage a = alerts[id];
        return (a.reporter, a.indicator, a.severity, a.status, a.maliciousWeight, a.benignWeight,
                a.commitEnd, a.revealEnd);
    }
}
