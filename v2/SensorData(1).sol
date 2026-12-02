// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Recebe leituras geradas por um programa C++ externo.
/// O valor é inteiro com sinal: o C++ envia a medida multiplicada por 100
/// (ex.: 23.57 °C -> 2357), pois Solidity não tem ponto flutuante.
contract SensorData {
    struct Reading {
        uint256 timestamp;
        int256 value;
        address sender;
    }

    Reading[] private readings;

    event ReadingStored(
        uint256 indexed index,
        uint256 timestamp,
        int256 value,
        address indexed sender
    );

    function storeReading(uint256 timestamp, int256 value) external {
        readings.push(Reading(timestamp, value, msg.sender));
        emit ReadingStored(readings.length - 1, timestamp, value, msg.sender);
    }

    function count() external view returns (uint256) {
        return readings.length;
    }

    function getReading(uint256 i)
        external
        view
        returns (uint256 timestamp, int256 value, address sender)
    {
        require(i < readings.length, "indice invalido");
        Reading storage r = readings[i];
        return (r.timestamp, r.value, r.sender);
    }
}
