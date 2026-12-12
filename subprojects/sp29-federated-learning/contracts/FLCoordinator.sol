// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import "./IFLCoordinator.sol";

interface IAgentRegistry {
    function isActive(address agent) external view returns (bool);
}

/// @title FLCoordinator -- SP29 skeleton (M1)
/// @notice One round at a time: open -> workers commit delta hashes during a block
///         window -> coordinator finalizes with the aggregate's hash. Rounds are
///         chained: round r+1 must start from the model round r produced.
contract FLCoordinator is IFLCoordinator {
    struct Round {
        bytes32 baseModelHash;
        bytes32 newModelHash;
        bytes32 resultHash;
        Method method;
        RoundStatus status;
        uint64 commitEnd;          // last block in which commits are accepted
        uint32 acceptedCount;
        address[] workers;
    }

    uint32 public constant MAX_WORKERS = 64;     // bounds per-round storage
    IAgentRegistry public immutable registry;
    address public immutable coordinator;
    uint64 public immutable commitBlocks;

    uint64 public override currentRound;
    bytes32 public override globalModelHash;
    mapping(uint64 => Round) internal rounds;
    mapping(uint64 => mapping(address => bytes32)) public commitments;
    mapping(uint64 => mapping(address => uint32)) public numSamples;

    error NotCoordinator();
    error NotActiveWorker();
    error BadPhase();
    error AlreadyCommitted();
    error BadArgument();

    modifier onlyCoordinator() {
        if (msg.sender != coordinator) revert NotCoordinator();
        _;
    }

    constructor(IAgentRegistry registry_, uint64 commitBlocks_) {
        if (commitBlocks_ == 0) revert BadArgument();
        registry = registry_;
        coordinator = msg.sender;
        commitBlocks = commitBlocks_;
    }

    function openRound(bytes32 baseHash, Method method) external onlyCoordinator returns (uint64) {
        if (method == Method.None || baseHash == bytes32(0)) revert BadArgument();
        if (currentRound != 0 && rounds[currentRound].status != RoundStatus.Finalized) revert BadPhase();
        if (currentRound != 0 && baseHash != globalModelHash) revert BadArgument();   // chained rounds
        uint64 r = ++currentRound;
        Round storage rd = rounds[r];
        rd.baseModelHash = baseHash;
        rd.method = method;
        rd.status = RoundStatus.Open;
        rd.commitEnd = uint64(block.number) + commitBlocks;
        globalModelHash = baseHash;
        emit RoundOpened(r, baseHash, method, rd.commitEnd);
        return r;
    }

    function commitUpdate(uint64 round, bytes32 commitment, uint32 samples) external {
        if (!registry.isActive(msg.sender)) revert NotActiveWorker();
        if (msg.sender == coordinator) revert NotActiveWorker();
        Round storage rd = rounds[round];
        if (rd.status != RoundStatus.Open || block.number > rd.commitEnd) revert BadPhase();
        if (commitments[round][msg.sender] != bytes32(0)) revert AlreadyCommitted();
        if (commitment == bytes32(0) || samples == 0) revert BadArgument();
        if (rd.workers.length >= MAX_WORKERS) revert BadArgument();
        commitments[round][msg.sender] = commitment;
        numSamples[round][msg.sender] = samples;
        rd.workers.push(msg.sender);
        emit UpdateCommitted(round, msg.sender, commitment, samples);
    }

    function finalizeRound(uint64 round, bytes32 newHash, bytes32 resultHash, uint32 accepted)
        external onlyCoordinator
    {
        Round storage rd = rounds[round];
        if (rd.status != RoundStatus.Open || block.number <= rd.commitEnd) revert BadPhase();
        if (newHash == bytes32(0) || resultHash == bytes32(0)) revert BadArgument();
        if (accepted == 0 || accepted > rd.workers.length) revert BadArgument();
        rd.newModelHash = newHash;
        rd.resultHash = resultHash;
        rd.acceptedCount = accepted;
        rd.status = RoundStatus.Finalized;
        globalModelHash = newHash;
        emit RoundFinalized(round, newHash, resultHash, accepted);
    }

    function verifyUpdate(uint64 round, address worker, bytes32 deltaHash) external view returns (bool) {
        bytes32 c = commitments[round][worker];
        return c != bytes32(0) && c == keccak256(abi.encodePacked(round, deltaHash, worker));
    }

    function getRound(uint64 round) external view returns (
        bytes32 baseModelHash, bytes32 newModelHash, bytes32 resultHash, Method method,
        RoundStatus status, uint64 commitEnd, uint32 acceptedCount, address[] memory workers)
    {
        Round storage rd = rounds[round];
        return (rd.baseModelHash, rd.newModelHash, rd.resultHash, rd.method, rd.status,
                rd.commitEnd, rd.acceptedCount, rd.workers);
    }
}
