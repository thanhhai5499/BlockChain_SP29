// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title IFLCoordinator -- SP29 frozen interface (M1)
/// @notice On-chain coordination of federated-learning rounds. Model deltas stay
///         off-chain; only their commitments and the aggregate's hash are recorded,
///         so every round can be re-checked from the chain (see docs/design.md).
///         commitment = keccak256(abi.encodePacked(uint64 round, bytes32 deltaHash, address worker))
interface IFLCoordinator {
    enum Method { None, Mean, Median, Krum, MultiKrum }
    enum RoundStatus { None, Open, Finalized }

    event RoundOpened(uint64 indexed round, bytes32 globalModelHash, Method method,
                      uint64 commitEnd);
    event UpdateCommitted(uint64 indexed round, address indexed worker, bytes32 commitment,
                          uint32 numSamples);
    event RoundFinalized(uint64 indexed round, bytes32 newGlobalModelHash, bytes32 resultHash,
                         uint32 acceptedCount);

    /// Coordinator opens round r+1 on top of the current global model; the method is
    /// fixed here, before any update is seen.
    function openRound(bytes32 globalModelHash, Method method) external returns (uint64 round);

    /// An active registered worker commits to its model delta (once per round).
    function commitUpdate(uint64 round, bytes32 commitment, uint32 numSamples) external;

    /// After the commit window, the coordinator records the new global model hash and the
    /// hash of the AggregationResult document (which lists accepted/rejected workers).
    function finalizeRound(uint64 round, bytes32 newGlobalModelHash, bytes32 resultHash,
                           uint32 acceptedCount) external;

    /// Anyone holding a worker's delta can check it against the on-chain commitment.
    function verifyUpdate(uint64 round, address worker, bytes32 deltaHash)
        external view returns (bool);

    function currentRound() external view returns (uint64);
    function globalModelHash() external view returns (bytes32);
}
