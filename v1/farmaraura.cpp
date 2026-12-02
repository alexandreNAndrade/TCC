#include <iostream>
#include <string>
#include <cstdlib>
#include <ctime>
#include <sstream>
#include <iomanip>

// Estrutura de dados simulada de um Prosumidor/Consumidor
struct P2POrder {
    uint32_t agentId;
    bool isSeller;    // true = Venda, false = Compra
    uint32_t energyWh; // Quantidade de energia em Wh
    uint32_t priceWei; // Preço em Wei/Wh
};

// Simula a geração de ordens com dados aleatórios
P2POrder generateRandomOrder(uint32_t id) {
    P2POrder order;
    order.agentId = id;
    order.isSeller = rand() % 2;
    order.energyWh = 1000 + (rand() % 4000); // 1 kWh a 5 kWh
    order.priceWei = 500 + (rand() % 500);   // Preço simulado
    return order;
}

// Simula o empacotamento em payload JSON-RPC seguindo a chamada de contrato
std::string buildJsonRpcPayload(const P2POrder& order) {
    std::ostringstream json;
    
    // ABI Selector para função submitOrder(uint256,bool,uint256,uint256) -> Exemplo: 0xa9059cbb
    std::string methodSelector = "0x4b2c12a0"; 
    
    // Nota: Em um ambiente real, aplica-se a segurança IEC 62351-8 (ECDSA) 
    // e o túnel TLS da IEC 62351-4 aqui antes do envio.

    json << "{\n"
         << "  \"jsonrpc\": \"2.0\",\n"
         << "  \"method\": \"eth_sendTransaction\",\n"
         << "  \"params\": [{\n"
         << "    \"from\": \"0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266\",\n"
         << "    \"to\": \"0x5FbDB2315678afecb367f032d93F642f64180aa3\",\n"
         << "    \"data\": \"" << methodSelector << "\"\n"
         << "  }],\n"
         << "  \"id\": " << order.agentId << "\n"
         << "}";
         
    return json.str();
}

int main() {
    srand(time(0));
    std::cout << "--- Inicializando Simulação P2P Microrrede (IEC 62351 / JSON-RPC) ---\n\n";

    for (int i = 1; i <= 3; ++i) {
        P2POrder order = generateRandomOrder(i);
        std::cout << "[Agente " << order.agentId << "] Ordem Gerada: " 
                  << (order.isSeller ? "VENDA" : "COMPRA") 
                  << " | Energia: " << order.energyWh << " Wh"
                  << " | Preço: " << order.priceWei << " u.m.\n";

        std::string jsonPayload = buildJsonRpcPayload(order);
        
        std::cout << "Payload JSON-RPC Gerado:\n" << jsonPayload << "\n";
        std::cout << "---------------------------------------------------------\n";
    }

    return 0;
}