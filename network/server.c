// server.c
// mini DHCP-ish server + forwarder with fragmentation and DELIVERY_ACK
// broadcast support + simulated packet loss
// written in the voice of robi: pissed-off comments, terse, no sugar

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <time.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <unistd.h>
#include <stdint.h>

#define PORT 5050
#define MAX_CLIENTS 128     // bump so you can spawn more test clients and annoy the server
#define MAX_ADDR 1000       // octets are 0..999 because we are chaotic

// broadcast address: special magic value
#define BROADCAST_A 999
#define BROADCAST_ADDR {BROADCAST_A, BROADCAST_A, BROADCAST_A, BROADCAST_A}

// simulated packet loss percentage (0..100). Tune it. 0 = no loss.
#define PACKET_LOSS_CHANCE 0

// wire opcodes: tiny and dumb by design
#define OPCODE_DHCP_REQUEST   1  // client -> server: gimme an address (like "give me attention")
#define OPCODE_DHCP_ASSIGN    2  // server -> client: here's the address, now behave
#define OPCODE_FORWARD        3  // client -> server: forward this fragment to dst
#define OPCODE_DELIVER        4  // server -> client: deliver fragment from src
#define OPCODE_DELIVERY_ACK   5  // client -> server: destination says full msg received; server -> source: notify

// small helpers. I could write macros but no, not today.
static bool addr_eq(const unsigned short a[4], const unsigned short b[4]) {
    return a[0]==b[0] && a[1]==b[1] && a[2]==b[2] && a[3]==b[3];
}
static bool is_broadcast(const unsigned short a[4]) {
    unsigned short b[4] = BROADCAST_ADDR;
    return addr_eq(a, b);
}

typedef struct {
    unsigned short assigned[MAX_CLIENTS][4];    // assigned addresses table
    struct sockaddr_in client_sa[MAX_CLIENTS];  // where each client sits (sockaddr)
    int count;                                  // how many poor souls are assigned
} dhcp_server;

static bool is_assigned(dhcp_server *s, unsigned short addr[4]) {
    for (int i=0;i<s->count;i++) if (addr_eq(s->assigned[i], addr)) return true;
    return false;
}

static int find_index_by_addr(dhcp_server *s, unsigned short addr[4]) {
    for (int i=0;i<s->count;i++) if (addr_eq(s->assigned[i], addr)) return i;
    return -1;
}

static int find_index_by_sock(dhcp_server *s, struct sockaddr_in *sa) {
    // compare IP:port pair (we store the client's sockaddr when they asked for DHCP)
    for (int i=0;i<s->count;i++) {
        if (s->client_sa[i].sin_addr.s_addr == sa->sin_addr.s_addr &&
            s->client_sa[i].sin_port == sa->sin_port) return i;
    }
    return -1;
}

static bool add_assigned_with_sock(dhcp_server *s, unsigned short addr[4], struct sockaddr_in *sa) {
    if (s->count >= MAX_CLIENTS) return false;
    memcpy(s->assigned[s->count], addr, sizeof(unsigned short)*4);
    s->client_sa[s->count] = *sa; // copy sockaddr; yes, struct copy is wholesome
    s->count++;
    return true;
}

static void random_free_address(dhcp_server *s, unsigned short out[4]) {
    unsigned short tmp[4];
    // brute force, lazy but works for POC
    do {
        for (int i = 0; i < 4; i++) tmp[i] = rand() % MAX_ADDR;
    } while (is_assigned(s, tmp));
        memcpy(out, tmp, sizeof(tmp));
}

static void print_assigned(dhcp_server *s) {
    if (s->count==0) { printf("[DHCP] none\n"); return; }
    printf("[DHCP] assigned (%d):\n", s->count);
    for (int i=0;i<s->count;i++) {
        printf(" %d: %hu.%hu.%hu.%hu -> %s:%d\n", i,
               s->assigned[i][0], s->assigned[i][1],
               s->assigned[i][2], s->assigned[i][3],
               inet_ntoa(s->client_sa[i].sin_addr), ntohs(s->client_sa[i].sin_port));
    }
}

// helper to send with simulated loss. returns 0 on success, -1 on failure (sendto error), 1 if simulated dropped.
static int sendto_with_loss(int sockfd, const void *buf, size_t len, int flags,
                            const struct sockaddr *dest_addr, socklen_t addrlen,
                            const char *log_prefix, uint32_t msg_id, uint16_t frag_idx, uint16_t total_frags)
{
    if ((rand() % 100) < PACKET_LOSS_CHANCE) {
        // simulating drop
        if (log_prefix) {
            printf("%s: simulated drop id=%u frag=%u/%u\n", log_prefix, msg_id, frag_idx+1, total_frags);
        }
        return 1;
    }
    ssize_t sent = sendto(sockfd, buf, len, flags, dest_addr, addrlen);
    if (sent != (ssize_t)len) {
        perror("sendto");
        return -1;
    }
    return 0;
}

int main(void) {
    srand(time(NULL));
    dhcp_server server = { .count = 0 };

    bool manual_pending = false;                // admin requested next address override
    unsigned short manual_addr[4] = {0,0,0,0};  // one-shot manual override

    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) { perror("socket"); return 1; }

    struct sockaddr_in servaddr, cliaddr;
    memset(&servaddr, 0, sizeof(servaddr));
    servaddr.sin_family = AF_INET;
    servaddr.sin_addr.s_addr = INADDR_ANY;
    servaddr.sin_port = htons(PORT);

    if (bind(sockfd, (struct sockaddr*)&servaddr, sizeof(servaddr)) < 0) {
        perror("bind"); close(sockfd); return 1;
    }

    printf("[SERVER] listening on UDP %d\n", PORT);
    printf("[SERVER] admin: set a b c d | auto | list | help | quit\n");
    printf("[SERVER] PACKET_LOSS_CHANCE=%d%% BROADCAST=%d.%d.%d.%d\n",
           PACKET_LOSS_CHANCE, BROADCAST_A, BROADCAST_A, BROADCAST_A, BROADCAST_A);

    for (;;) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(sockfd, &rfds);
        FD_SET(STDIN_FILENO, &rfds);
        int maxfd = (sockfd > STDIN_FILENO) ? sockfd : STDIN_FILENO;
        int sel = select(maxfd+1, &rfds, NULL, NULL, NULL);
        if (sel < 0) { perror("select"); break; }

        // admin console stuff (you can spam "set" while server runs)
        if (FD_ISSET(STDIN_FILENO, &rfds)) {
            char line[128];
            if (!fgets(line, sizeof(line), stdin)) continue;
            line[strcspn(line, "\r\n")] = '\0';
            if (strncmp(line,"set ",4)==0) {
                unsigned int a,b,c,d;
                int got = sscanf(line+4, "%u %u %u %u", &a,&b,&c,&d);
                if (got==4 && a<MAX_ADDR && b<MAX_ADDR && c<MAX_ADDR && d<MAX_ADDR) {
                    manual_pending = true;
                    manual_addr[0]=(unsigned short)a; manual_addr[1]=(unsigned short)b;
                    manual_addr[2]=(unsigned short)c; manual_addr[3]=(unsigned short)d;
                    printf("[ADMIN] next forced to %hu.%hu.%hu.%hu\n",
                           manual_addr[0],manual_addr[1],manual_addr[2],manual_addr[3]);
                } else printf("[ADMIN] malformed set. read the manual you lazy bastard\n");
            } else if (strcmp(line,"auto")==0) {
                manual_pending = false; printf("[ADMIN] manual cancelled. chaos resumes.\n");
            } else if (strncmp(line,"list",4)==0) {
                print_assigned(&server);
            } else if (strncmp(line,"help",4)==0) {
                printf("set a b c d | auto | list | help | quit\n");
            } else if (strncmp(line,"quit",4)==0) {
                printf("[SERVER] graceful-ish shutdown. bye.\n"); break;
            } else {
                printf("[ADMIN] unknown command: '%s'\n", line);
            }
        }

        // network events: DHCP requests, forwards, etc.
        if (FD_ISSET(sockfd, &rfds)) {
            unsigned char buf[1536];
            socklen_t alen = sizeof(cliaddr);
            ssize_t n = recvfrom(sockfd, buf, sizeof(buf), 0, (struct sockaddr*)&cliaddr, &alen);
            if (n <= 0) { if (n<0) perror("recvfrom"); continue; }
            unsigned char opcode = buf[0];

            if (opcode == OPCODE_DHCP_REQUEST) {
                unsigned short assigned[4];
                if (manual_pending) {
                    if (is_assigned(&server, manual_addr)) {
                        printf("[ADMIN] manual override %hu.%hu.%hu.%hu already taken, auto-assigning\n",
                               manual_addr[0], manual_addr[1], manual_addr[2], manual_addr[3]);
                        random_free_address(&server, assigned);
                    } else {
                        memcpy(assigned, manual_addr, sizeof(assigned));
                        manual_pending = false; // one-shot, remember?
                        printf("[DHCP] manual used %hu.%hu.%hu.%hu\n", assigned[0],assigned[1],assigned[2],assigned[3]);
                    }
                } else {
                    random_free_address(&server, assigned);
                    printf("[DHCP] assigned %hu.%hu.%hu.%hu\n", assigned[0],assigned[1],assigned[2],assigned[3]);
                }

                if (!add_assigned_with_sock(&server, assigned, &cliaddr)) {
                    // server full — lame, send zeros back so client knows it failed
                    unsigned char out[1+sizeof(unsigned short)*4];
                    out[0] = OPCODE_DHCP_ASSIGN;
                    unsigned short zero[4] = {0,0,0,0};
                    memcpy(out+1, zero, sizeof(zero));
                    sendto_with_loss(sockfd, out, sizeof(out), 0, (struct sockaddr*)&cliaddr, alen, "[SERVER DHCP]", 0, 0, 0);
                    continue;
                }

                // reply: opcode + assigned address
                unsigned char out[1+sizeof(unsigned short)*4];
                out[0] = OPCODE_DHCP_ASSIGN;
                memcpy(out+1, assigned, sizeof(assigned));
                sendto_with_loss(sockfd, out, sizeof(out), 0, (struct sockaddr*)&cliaddr, alen, "[SERVER DHCP]", 0, 0, 0);
            }
            else if (opcode == OPCODE_FORWARD) {
                // parse forwarded fragment from client
                // layout (ugly): [opcode][proto][msgid(4)][total_frags(2)][frag_idx(2)][src(4 ush)][dst(4 ush)][payload...]
                if ((size_t)n < 1+1+4+2+2 + sizeof(unsigned short)*8) { /* malformed: drop it */ continue; }
                unsigned char *p = buf + 1;
                unsigned char proto = p[0]; p += 1;
                uint32_t msg_id; memcpy(&msg_id, p, 4); p += 4;
                uint16_t total_frags; memcpy(&total_frags, p, 2); p += 2;
                uint16_t frag_idx; memcpy(&frag_idx, p, 2); p += 2;
                unsigned short src_addr[4]; memcpy(src_addr, p, sizeof(unsigned short)*4); p += sizeof(unsigned short)*4;
                unsigned short dst_addr[4]; memcpy(dst_addr, p, sizeof(unsigned short)*4); p += sizeof(unsigned short)*4;
                size_t payload_len = (size_t)n - (p - buf);

                int dst_idx = find_index_by_addr(&server, dst_addr);
                unsigned short broadcast[4] = BROADCAST_ADDR;
                bool do_broadcast = is_broadcast(dst_addr);

                // construct delivery packet: [opcode][proto][msgid][total][frag_idx][src_addr][payload]
                size_t out_len = 1 + 1 + 4 + 2 + 2 + sizeof(unsigned short)*4 + payload_len;
                unsigned char *out = malloc(out_len);
                if (!out) continue; // out of memory? dramatic but possible
                unsigned char *q = out;
                q[0] = OPCODE_DELIVER; q++;
                q[0] = proto; q++;
                memcpy(q, &msg_id, 4); q += 4;
                memcpy(q, &total_frags, 2); q += 2;
                memcpy(q, &frag_idx, 2); q += 2;
                memcpy(q, src_addr, sizeof(unsigned short)*4); q += sizeof(unsigned short)*4;
                memcpy(q, p, payload_len);

                if (do_broadcast) {
                    // send to everyone except the source
                    printf("[SERVER] broadcasting frag %u/%u id=%u proto=%u\n", frag_idx+1, total_frags, msg_id, proto);
                    for (int i=0;i<server.count;i++) {
                        if (addr_eq(server.assigned[i], src_addr)) continue; // don't echo to sender
                        int rc = sendto_with_loss(sockfd, out, out_len, 0,
                                                  (struct sockaddr*)&server.client_sa[i],
                                                  sizeof(server.client_sa[i]),
                                                  "[SERVER BROADCAST]", msg_id, frag_idx, total_frags);
                        if (rc == -1) {
                            // send error logged inside helper, keep trying others
                        }
                    }
                } else {
                    if (dst_idx < 0) {
                        // destination unknown — drop it. no forwarding to the void.
                        printf("[SERVER] forward: dst %hu.%hu.%hu.%hu unknown, drop\n",
                               dst_addr[0], dst_addr[1], dst_addr[2], dst_addr[3]);
                    } else {
                        int rc = sendto_with_loss(sockfd, out, out_len, 0,
                                                  (struct sockaddr*)&server.client_sa[dst_idx],
                                                  sizeof(server.client_sa[dst_idx]),
                                                  "[SERVER FORWARD]", msg_id, frag_idx, total_frags);
                        if (rc == 0) {
                            printf("[SERVER] forwarded frag %u/%u id=%u proto=%u -> %hu.%hu.%hu.%hu (%zd bytes)\n",
                                   frag_idx+1, total_frags, msg_id, proto,
                                   dst_addr[0],dst_addr[1],dst_addr[2],dst_addr[3], payload_len);
                        }
                    }
                }
                free(out);
            }
            else if (opcode == OPCODE_DELIVERY_ACK) {
                // destination told server "I assembled msg_id from src_addr", so notify original sender
                // layout: [opcode][msgid(4)][src_addr(4 ush)]
                if ((size_t)n < 1 + 4 + sizeof(unsigned short)*4) continue;
                uint32_t msg_id; memcpy(&msg_id, buf+1, 4);
                unsigned short src_addr[4]; memcpy(src_addr, buf+1+4, sizeof(unsigned short)*4);

                int src_idx = find_index_by_addr(&server, src_addr);
                if (src_idx < 0) {
                    printf("[SERVER] got delivery-ack for unknown src %hu.%hu.%hu.%hu\n",
                           src_addr[0],src_addr[1],src_addr[2],src_addr[3]);
                    continue;
                }

                // forward ACK to source: [opcode][msgid(4)]
                unsigned char out[1+4];
                out[0] = OPCODE_DELIVERY_ACK;
                memcpy(out+1, &msg_id, 4);
                int rc = sendto_with_loss(sockfd, out, sizeof(out), 0,
                                          (struct sockaddr*)&server.client_sa[src_idx],
                                          sizeof(server.client_sa[src_idx]),
                                          "[SERVER ACK]", msg_id, 0, 0);
                if (rc == 0) {
                    printf("[SERVER] forwarded DELIVERY_ACK id=%u to source %hu.%hu.%hu.%hu\n",
                           msg_id, src_addr[0],src_addr[1],src_addr[2],src_addr[3]);
                }
            }
            else {
                printf("[SERVER] unknown opcode %u from %s:%d\n", opcode, inet_ntoa(cliaddr.sin_addr), ntohs(cliaddr.sin_port));
            }
        }
    } // main loop

    close(sockfd);
    return 0;
}
