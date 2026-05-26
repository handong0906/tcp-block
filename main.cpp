#include <pcap.h>
#include <stdbool.h>
#include <stdio.h>
#include <iostream>
#include <string_view>
#include <cstring>
#include <stdint.h>
#include "header.h"

void usage() {
	printf("syntax : tcp-block <interface> <pattern>\n");
	printf("sample : tcp-block wlan0 Host: test.gilgil.net\n");
}

uint8_t MyMac[6] = {0x00, 0x0c, 0x29, 0x3d, 0xf4, 0x62};

uint16_t checksum(int count, uint16_t* buffer) {
    uint32_t sum = 0;

    while (count > 1) {
        sum += *buffer++; 
        count -= 2;        
    }

    if (count > 0) sum += * (unsigned char *) buffer;

    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    return (uint16_t)(~sum);
}


int craft_forward(const u_char* packet, uint8_t* buf, int payload_len){

    ethheader* eth1 = (ethheader*)packet;
    ethheader* eth2 = (ethheader*)buf;
    memcpy(eth2->ether_dstMAC,eth1->ether_dstMAC,6);
    memcpy(eth2->ether_srcMAC,MyMac, 6);
    eth2->ether_next_type = htons(0x0800);
    
    ipheader* ip1 = (ipheader*)(packet + sizeof(ethheader));
    ipheader* ip2 = (ipheader*)(buf + sizeof(ethheader));
    ip2->version_ihl = (4 << 4) | 5;
    ip2->dscp_ecn = 0;
    ip2->total_length = htons(ip2->get_header_len() + 20); 
    ip2->identification = htons(rand() % 65535);
    ip2->flags_offset = htons(0x4000);
    ip2->ttl = ip1->ttl;
    ip2->protocol = 6;
    ip2->checksum = 0;
    ip2->srcIP = ip1->srcIP; 
    ip2->dstIP = ip1->dstIP;
    ip2->checksum = checksum(ip2->get_header_len(), (uint16_t*)ip2); //이 함수가 내뱉는 데이터는 cpu에 의해 little-endian이므로
                                                                     // 이걸 그대로 갖다 쓰면 바이트 오더 변환 필요 없음


    tcpheader* tcp1 = (tcpheader*)(packet + sizeof(ethheader) + ip1->get_header_len());
    tcpheader* tcp2 = (tcpheader*)(buf + sizeof(ethheader) + ip2->get_header_len());
    tcp2->srcport = tcp1->srcport;
    tcp2->dstport = tcp1->dstport;
    tcp2->seqnum = htonl(ntohl(tcp1->seqnum) + payload_len);
    tcp2->acknum = tcp1->acknum;
    tcp2->offset_reserved = (5 << 4) | 0;
    tcp2->flags = 0x14; //00010100 (ACK,RST)
    tcp2->window = tcp1->window;
    tcp2->checksum = 0;
    tcp2->urgpointer = 0;

    pseudo_header psd;
    psd.srcIP = ip2->srcIP;          
    psd.dstIP = ip2->dstIP;         
    psd.reserved = 0x00;
    psd.protocol = ip2->protocol;    
    psd.tcp_len = htons(tcp2->get_header_len()); //RST이라 데이터 x

    char buf_for_chk[4096];
    uint32_t cursor = 0;
    memcpy(buf_for_chk, &psd, sizeof(pseudo_header));
    cursor += sizeof(pseudo_header);
    memcpy(buf_for_chk + cursor, tcp2, tcp2->get_header_len());
    cursor += tcp2->get_header_len();
    
    tcp2->checksum = checksum(cursor, (uint16_t*)buf_for_chk);

    int total_packet_len = sizeof(ethheader) + ip2->get_header_len() + tcp2->get_header_len();
    return total_packet_len;
}

int craft_backward(const u_char* packet, uint8_t* buf, int payload_len){

    const char* redirect_msg = "HTTP/1.0 302 Redirect\r\nLocation: http://warning.or.kr\r\n\r\n";
    uint32_t http_payload_len = strlen(redirect_msg);

    ethheader* eth1 = (ethheader*)packet;
    ethheader* eth2 = (ethheader*)buf;
    
    memcpy(eth2->ether_dstMAC,eth1->ether_srcMAC,6);
    memcpy(eth2->ether_srcMAC,MyMac, 6);
    eth2->ether_next_type = htons(0x0800);
    
    ipheader* ip1 = (ipheader*)(packet + sizeof(ethheader));
    ipheader* ip2 = (ipheader*)(buf + sizeof(ethheader));
    ip2->version_ihl = (4 << 4) | 5;
    ip2->dscp_ecn = 0;
    ip2->total_length = htons(ip2->get_header_len() + 20 + http_payload_len);
    ip2->identification = htons(rand() % 65535);
    ip2->flags_offset = htons(0x4000);
    ip2->ttl = 128;
    ip2->protocol = 6;
    ip2->checksum = 0;
    ip2->srcIP = ip1->dstIP; 
    ip2->dstIP = ip1->srcIP;
    ip2->checksum = checksum(ip2->get_header_len(), (uint16_t*)ip2); 
    
    tcpheader* tcp1 = (tcpheader*)(packet + sizeof(ethheader) + ip1->get_header_len());
    tcpheader* tcp2 = (tcpheader*)(buf + sizeof(ethheader) + ip2->get_header_len());                                                             
    tcp2->srcport = tcp1->dstport;
    tcp2->dstport = tcp1->srcport;
    tcp2->seqnum = tcp1->acknum;
    tcp2->acknum = ntohl((tcp1->seqnum) + payload_len);
    tcp2->offset_reserved = (5 << 4) | 0;
    tcp2->flags = 0x11; //00010001 (ACK,FIN)
    tcp2->window = tcp1->window;
    tcp2->checksum = 0;
    tcp2->urgpointer = 0;

    pseudo_header psd;
    psd.srcIP = ip2->srcIP;          
    psd.dstIP = ip2->dstIP;         
    psd.reserved = 0x00;
    psd.protocol = ip2->protocol;    
    psd.tcp_len = htons(tcp2->get_header_len() + http_payload_len);

    char buf_for_chk[4096];
    uint32_t cursor = 0;
    memcpy(buf_for_chk, &psd, sizeof(pseudo_header));
    cursor += sizeof(pseudo_header);
    memcpy(buf_for_chk + cursor, tcp2, (tcp2->get_header_len() + http_payload_len));
    cursor += tcp2->get_header_len();
    memcpy(buf_for_chk + cursor, redirect_msg, http_payload_len);
    cursor += http_payload_len;
    
    tcp2->checksum = checksum(cursor, (uint16_t*)buf_for_chk);

    uint8_t* payload_target = buf + sizeof(ethheader) + ip2->get_header_len() + tcp2->get_header_len();

    memcpy(payload_target, redirect_msg, http_payload_len);

    int total_packet_len = sizeof(ethheader) + ip2->get_header_len() + tcp2->get_header_len() + http_payload_len;
    
    return total_packet_len;

}

struct Param{
	char* dev_;
};

Param param = {
	.dev_ = NULL
};

bool parse(Param* param, int argc, char* argv[]) {
	if (argc != 3) {
		usage();
		return false;
	}
	param->dev_ = argv[1];
	return true;
}



int main(int argc, char* argv[]){
    if (!parse(&param, argc, argv))
		return -1;

	char errbuf[PCAP_ERRBUF_SIZE];
	pcap_t* pcap = pcap_open_live(param.dev_, BUFSIZ, 1, 1000, errbuf);
	if (pcap == NULL) {
		fprintf(stderr, "pcap_open_live(%s) return null - %s\n", param.dev_, errbuf);
		return -1;
	}

    std::string_view target_pattern(argv[2]);

    while(1){
        struct pcap_pkthdr* header;
		const u_char* packet;
		int res = pcap_next_ex(pcap, &header, &packet);
		if (res == 0) continue;
		if (res == PCAP_ERROR || res == PCAP_ERROR_BREAK) {
			printf("pcap_next_ex return %d(%s)\n", res, pcap_geterr(pcap));
			break;
		}

        ethheader* eth = (ethheader*)packet;
        if (ntohs(eth->ether_next_type) != 0x0800) continue;
        
        ipheader* ip = (ipheader*)(packet + sizeof(ethheader));
        if (ip->protocol != 6) continue;
        
        tcpheader* tcp = (tcpheader*)(packet + sizeof(ethheader) + ip->get_header_len());

        uint16_t ip_total_len = ntohs(ip->total_length);
        uint32_t headers_len = ip->get_header_len() + tcp->get_header_len();
        
        int payload_len = ip_total_len - headers_len;


        const u_char* payload = packet + sizeof(ethheader) + ip->get_header_len() + tcp->get_header_len();
        if (payload_len > 0) {

            const u_char* payload = packet + sizeof(ethheader) + headers_len;
            
            std::string_view payload_str(reinterpret_cast<const char*>(payload), payload_len);
            
            if (payload_str.find(target_pattern) != std::string_view::npos) {
                std::cout << "Must Be Blocked! " << target_pattern << "\n";

                uint8_t forward_packet[4096] = {0};
                int forward_len = craft_forward(packet, forward_packet, payload_len);
                if (pcap_sendpacket(pcap, forward_packet, forward_len) != 0) {
                    std::cerr << "Forward 패킷 전송 실패: " << pcap_geterr(pcap) << "\n";
                } else {
                    std::cout << "Forward RST 패킷 전송 완료 (" << forward_len << " bytes)\n";
                }
                
                uint8_t backword_packet[4096] = {0};
                int backward_len = craft_backward(packet, backword_packet, payload_len);
                if (pcap_sendpacket(pcap, backword_packet, backward_len) != 0) {
                    std::cerr << "Backward 패킷 전송 실패: " << pcap_geterr(pcap) << "\n";
                } else {
                    std::cout << "Backward FIN 패킷 전송 완료 (" << backward_len << " bytes)\n";
                }
            }
        }
    }


}