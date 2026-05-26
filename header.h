#include <stdint.h>

#pragma pack(push, 1)
struct ethheader {
    uint8_t ether_dstMAC[6];
    uint8_t ether_srcMAC[6];
    uint16_t ether_next_type;
};
#pragma pack(pop)

#pragma pack(push, 1)
struct ipheader {
    uint8_t version_ihl;
    uint8_t dscp_ecn;
    uint16_t total_length;
    uint16_t identification;
    uint16_t flags_offset;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t checksum;
    uint32_t srcIP;
    uint32_t dstIP;
    
    uint8_t get_header_len() const {
        return (version_ihl & 0x0F) * 4;
    }

};
#pragma pack(pop)

#pragma pack(push, 1)
struct tcpheader {
    uint16_t srcport;
    uint16_t dstport;
    uint32_t seqnum;
    uint32_t acknum;
    uint8_t offset_reserved;
    uint8_t flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgpointer;
        
    uint8_t get_header_len() const {
        return ((offset_reserved >> 4) & 0x0F) * 4;
    }
};
#pragma pack(pop)

#pragma pack(push, 1)
struct pseudo_header{
    uint32_t srcIP;
    uint32_t dstIP;
    uint8_t reserved;
    uint8_t protocol;
    uint16_t tcp_len;
};
#pragma pack(pop)