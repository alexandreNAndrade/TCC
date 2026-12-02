// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Recebe leituras de um gateway C++ que aplica a arquitetura IEC 62351.
/// Reflete on-chain os controles da série:
///  - RBAC (62351-8): somente contas com papel OPERATOR/ENGINEER gravam leituras;
///    somente SECADM altera papéis.
///  - Anti-replay (62351-5/-6): `seq` precisa ser estritamente crescente por remetente.
///  - Janela de tempo: `timestamp` deve estar próximo de `block.timestamp`.
///  - `tag` = HMAC-SHA256 calculado off-chain com a chave de sessão (62351-9). Não é verificado
///    on-chain (a chave não pode ser pública); fica registrado para auditoria pelo centro de controle.
/// O valor é inteiro com sinal: o C++ envia a medida multiplicada por 100 (23.57 -> 2357).
contract SensorData {
    // papéis como máscara de bits
    uint8 public constant ROLE_VIEWER = 1;
    uint8 public constant ROLE_OPERATOR = 2;
    uint8 public constant ROLE_ENGINEER = 4;
    uint8 public constant ROLE_SECADM = 8;

    struct Reading {
        uint256 timestamp;
        int256 value;
        address sender;
        uint64 seq;
        bytes32 tag;
    }

    mapping(address => uint8) public roles;
    mapping(address => uint64) public lastSeq;
    uint256 public maxSkew = 300; // segundos
    Reading[] private readings;

    event ReadingStored(
        uint256 indexed index,
        uint256 timestamp,
        int256 value,
        address indexed sender,
        uint64 seq,
        bytes32 tag
    );
    event RolesChanged(address indexed account, uint8 newRoles, address indexed by); // trilha de auditoria (62351-14)
    event MaxSkewChanged(uint256 newMaxSkew, address indexed by);

    modifier onlyRole(uint8 mask) {
        require(roles[msg.sender] & mask != 0, "RBAC: acesso negado");
        _;
    }

    constructor() {
        roles[msg.sender] = ROLE_SECADM | ROLE_OPERATOR;
        emit RolesChanged(msg.sender, roles[msg.sender], msg.sender);
    }

    function setRoles(address account, uint8 newRoles) external onlyRole(ROLE_SECADM) {
        roles[account] = newRoles;
        emit RolesChanged(account, newRoles, msg.sender);
    }

    function setMaxSkew(uint256 seconds_) external onlyRole(ROLE_SECADM) {
        maxSkew = seconds_;
        emit MaxSkewChanged(seconds_, msg.sender);
    }

    function storeReading(uint256 timestamp, int256 value, uint64 seq, bytes32 tag)
        external
        onlyRole(ROLE_OPERATOR | ROLE_ENGINEER)
    {
        require(seq > lastSeq[msg.sender], "replay: seq nao crescente");
        uint256 diff = block.timestamp > timestamp ? block.timestamp - timestamp : timestamp - block.timestamp;
        require(diff <= maxSkew, "timestamp fora da janela");

        lastSeq[msg.sender] = seq;
        readings.push(Reading(timestamp, value, msg.sender, seq, tag));
        emit ReadingStored(readings.length - 1, timestamp, value, msg.sender, seq, tag);
    }

    function count() external view returns (uint256) {
        return readings.length;
    }

    function getReading(uint256 i)
        external
        view
        returns (uint256 timestamp, int256 value, address sender, uint64 seq, bytes32 tag)
    {
        require(i < readings.length, "indice invalido");
        Reading storage r = readings[i];
        return (r.timestamp, r.value, r.sender, r.seq, r.tag);
    }
}
