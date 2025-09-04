// client.c
// persistent client, fragmentation + TCP/UDP emulation + flags: sent, sent_successfully, received
// comments are very on-brand: irritated, sarcastic, brutally honest
// supports broadcast and simulated packet loss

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

#define SERVER_IP "127.0.0.1"
#define SERVER_PORT 5050

#define DPS 8
#define DTTL 40

// fragmentation: keep each UDP-ish packet beneath ~512 bytes
#define FRAG_PAYLOAD 480
#define MAX_CONCURRENT_MSGS 64
#define MAX_FRAGS_PER_MSG 65535

// simulated packet loss percentage (0..100). Tune it.
#define PACKET_LOSS_CHANCE 0

// broadcast address
#define BROADCAST_A 999
#define BROADCAST_ADDR {BROADCAST_A, BROADCAST_A, BROADCAST_A, BROADCAST_A}

// wire opcodes — same ugly protocol as server
#define OPCODE_DHCP_REQUEST   1
#define OPCODE_DHCP_ASSIGN    2
#define OPCODE_FORWARD        3
#define OPCODE_DELIVER        4
#define OPCODE_DELIVERY_ACK   5

// local "package" structs — toy CPU-level stuff, not real sockets (yet)
typedef struct package {
    unsigned short int ttl;
    unsigned short int destination[4];
    unsigned short int source[4];
    char data[DPS];
    struct {
        bool sent;
        bool sent_successfully;
        bool received;
    } protocol;
} test;

struct package_override {
    unsigned int ttl;
    unsigned short int source[4];
    unsigned short int destination[4];
    char data[]; // flexible: malloc me if message is big and you want chaos
};

// tracking state per logical message
typedef struct {
    uint32_t msg_id;
    bool active;
    bool is_tcp; // was this a TCP-send (so we want ACKs) or UDP (best-effort)
    bool sent;
    bool sent_successfully;
    bool received;
} msg_state;

// reassembly structure to collect fragments until full message is formed
typedef struct {
    uint32_t msg_id;
    unsigned short src_addr[4];
    uint16_t total_frags;
    uint16_t received_count;
    char **frags;
    size_t *frag_len;
    bool *got;
    bool active;
} reasm;

static void readln(char *buf, size_t sz) {
    if (!fgets(buf, (int)sz, stdin)) { buf[0] = '\0'; return; }
    buf[strcspn(buf, "\r\n")] = '\0';
}

static bool parse_dot_addr(const char *s, unsigned short arr[4]) {
    unsigned int a,b,c,d;
    if (sscanf(s, "%u.%u.%u.%u", &a,&b,&c,&d) == 4) {
        if (a<1000 && b<1000 && c<1000 && d<1000) {
            arr[0]=(unsigned short)a; arr[1]=(unsigned short)b;
            arr[2]=(unsigned short)c; arr[3]=(unsigned short)d;
            return true;
        }
    }
    return false;
}

static bool addr_eq(const unsigned short a[4], const unsigned short b[4]) {
    return a[0]==b[0] && a[1]==b[1] && a[2]==b[2] && a[3]==b[3];
}
static bool is_broadcast_addr(const unsigned short a[4]) {
    unsigned short b[4] = BROADCAST_ADDR;
    return addr_eq(a, b);
}

struct package_override *create_udp(unsigned short *src, unsigned short *dst, const char *msg, size_t payload_len, unsigned int ttl) {
    struct package_override *p = malloc(sizeof(struct package_override) + payload_len);
    if (!p) { perror("malloc"); return NULL; }
    p->ttl = ttl;
    memcpy(p->source, src, sizeof(unsigned short)*4);
    memcpy(p->destination, dst, sizeof(unsigned short)*4);
    memcpy(p->data, msg, payload_len);
    return p;
}

void send_tcp_local(test *pkg) {
    pkg->protocol.sent = true;
    printf("[TCP-LOCAL] %hu.%hu.%hu.%hu -> %hu.%hu.%hu.%hu | ttl=%hu | data=\"%s\"\n",
           pkg->source[0],pkg->source[1],pkg->source[2],pkg->source[3],
           pkg->destination[0],pkg->destination[1],pkg->destination[2],pkg->destination[3],
           pkg->ttl, pkg->data);
}
void send_udp_local(struct package_override *pkg) {
    printf("[UDP-LOCAL] %hu.%hu.%hu.%hu -> %hu.%hu.%hu.%hu | ttl=%u | data=\"%s\"\n",
           pkg->source[0],pkg->source[1],pkg->source[2],pkg->source[3],
           pkg->destination[0],pkg->destination[1],pkg->destination[2],pkg->destination[3],
           pkg->ttl, pkg->data);
}

// tiny msg_id generator; not crypto, not RFC, just OK for POC
static uint32_t gen_msg_id(void) {
    static uint32_t x = 0;
    return (uint32_t) (time(NULL) ^ (rand()<<16) ^ (++x));
}

// DHCP request; blocking and painfully synchronous — like me at 3AM
bool dhcp_request_blocking(int sockfd, struct sockaddr_in *servaddr, unsigned short out[4]) {
    unsigned char req = OPCODE_DHCP_REQUEST;
    if (sendto(sockfd, &req, 1, 0, (struct sockaddr*)servaddr, sizeof(*servaddr)) != 1) { perror("sendto"); return false; }

    unsigned char buf[1024];
    socklen_t len = sizeof(*servaddr);
    ssize_t n = recvfrom(sockfd, buf, sizeof(buf), 0, NULL, &len);
    if (n <= 0) { if (n<0) perror("recvfrom"); return false; }
    if (buf[0] != OPCODE_DHCP_ASSIGN) { fprintf(stderr,"unexpected dhcp reply, what the fuck\n"); return false; }
    if ((size_t)n < 1 + sizeof(unsigned short)*4) { fprintf(stderr,"short dhcp assign\n"); return false; }
    memcpy(out, buf+1, sizeof(unsigned short)*4);
    return true;
}

// send single fragment as a FORWARD to server (with simulated local send-drop)
bool send_fragment_to_server(int sockfd, struct sockaddr_in *servaddr,
                             unsigned char proto_flag, uint32_t msg_id,
                             uint16_t total_frags, uint16_t frag_idx,
                             unsigned short src[4], unsigned short dst[4],
                             const void *payload, size_t payload_len)
{
    // simulate local send loss (client-side)
    if ((rand() % 100) < PACKET_LOSS_CHANCE) {
        printf("[CLIENT] simulated local drop of frag %u/%u id=%u\n", frag_idx+1, total_frags, msg_id);
        // pretend success so sender state moves on (we're simulating network unreliability)
        return true;
    }

    // layout: [opcode][proto][msgid(4)][total_frags(2)][frag_idx(2)][src(4 ush)][dst(4 ush)][payload]
    size_t header = 1 + 1 + 4 + 2 + 2 + sizeof(unsigned short)*8;
    size_t buf_len = header + payload_len;
    unsigned char *buf = malloc(buf_len);
    if (!buf) return false;
    unsigned char *p = buf;
    p[0] = OPCODE_FORWARD; p++;
    p[0] = proto_flag; p++;
    memcpy(p, &msg_id, 4); p += 4;
    memcpy(p, &total_frags, 2); p += 2;
    memcpy(p, &frag_idx, 2); p += 2;
    memcpy(p, src, sizeof(unsigned short)*4); p += sizeof(unsigned short)*4;
    memcpy(p, dst, sizeof(unsigned short)*4); p += sizeof(unsigned short)*4;
    memcpy(p, payload, payload_len);

    ssize_t sent = sendto(sockfd, buf, buf_len, 0, (struct sockaddr*)servaddr, sizeof(*servaddr));
    free(buf);
    return sent == (ssize_t)buf_len;
}

// tell server we assembled everything so it can notify the sender (delivery ACK)
bool send_delivery_ack_to_server(int sockfd, struct sockaddr_in *servaddr, uint32_t msg_id, unsigned short src_addr[4]) {
    // layout: [opcode][msgid(4)][src(4 ush)]
    unsigned char buf[1 + 4 + sizeof(unsigned short)*4];
    buf[0] = OPCODE_DELIVERY_ACK;
    memcpy(buf+1, &msg_id, 4);
    memcpy(buf+1+4, src_addr, sizeof(unsigned short)*4);

    // simulate local loss of the ACK sometimes too (why not)
    if ((rand() % 100) < PACKET_LOSS_CHANCE) {
        printf("[CLIENT] simulated drop of DELIVERY_ACK for id=%u (local)\n", msg_id);
        return true; // pretend it was "sent"
    }

    ssize_t sent = sendto(sockfd, buf, sizeof(buf), 0, (struct sockaddr*)servaddr, sizeof(*servaddr));
    return sent == (ssize_t)sizeof(buf);
}

// state arrays
static msg_state states[MAX_CONCURRENT_MSGS];
static reasm reasm_buf[MAX_CONCURRENT_MSGS];

msg_state *alloc_state(void) {
    for (int i=0;i<MAX_CONCURRENT_MSGS;i++) if (!states[i].active) { memset(&states[i],0,sizeof(states[i])); states[i].active=true; return &states[i]; }
    return NULL;
}
msg_state *find_state_by_msgid(uint32_t id) {
    for (int i=0;i<MAX_CONCURRENT_MSGS;i++) if (states[i].active && states[i].msg_id==id) return &states[i];
    return NULL;
}
void free_state(msg_state *s) { if (!s) return; s->active=false; }

// reassembly helpers
reasm *alloc_reasm(uint32_t msg_id, unsigned short src[4], uint16_t total_frags) {
    for (int i=0;i<MAX_CONCURRENT_MSGS;i++) if (!reasm_buf[i].active) {
        reasm *r = &reasm_buf[i];
        r->active = true;
        r->msg_id = msg_id;
        memcpy(r->src_addr, src, sizeof(unsigned short)*4);
        r->total_frags = total_frags;
        r->received_count = 0;
        r->frags = calloc(total_frags, sizeof(char*));
        r->frag_len = calloc(total_frags, sizeof(size_t));
        r->got = calloc(total_frags, sizeof(bool));
        if (!r->frags || !r->frag_len || !r->got) { free(r->frags); free(r->frag_len); free(r->got); r->active=false; return NULL; }
        return r;
    }
    return NULL;
}
reasm *find_reasm(uint32_t msg_id) {
    for (int i=0;i<MAX_CONCURRENT_MSGS;i++) if (reasm_buf[i].active && reasm_buf[i].msg_id==msg_id) return &reasm_buf[i];
    return NULL;
}
void free_reasm(reasm *r) {
    if (!r || !r->active) return;
    for (int i=0;i<r->total_frags;i++) free(r->frags[i]);
    free(r->frags); free(r->frag_len); free(r->got);
    r->active=false;
}

// assemble fragments into one contiguous message (caller must free)
char *reassemble_and_consume(reasm *r, size_t *out_len) {
    if (!r) return NULL;
    size_t total=0;
    for (int i=0;i<r->total_frags;i++) total += r->frag_len[i];
    char *msg = malloc(total+1);
    if (!msg) return NULL;
    size_t off=0;
    for (int i=0;i<r->total_frags;i++) {
        memcpy(msg+off, r->frags[i], r->frag_len[i]);
        off += r->frag_len[i];
    }
    msg[total]=0;
    *out_len = total;
    return msg;
}

// when a DELIVER fragment arrives, handle reassembly and, if complete, print + ack
void handle_deliver_fragment(int sockfd, struct sockaddr_in *servaddr, unsigned char *buf, ssize_t n, unsigned short my_addr[4]) {
    // layout: [opcode][proto][msgid(4)][total_frags(2)][frag_idx(2)][src(4 ush)][payload]
    if ((size_t)n < 1+1+4+2+2 + sizeof(unsigned short)*4) return;
    unsigned char *p = buf+1;
    unsigned char proto = p[0]; p++;
    uint32_t msg_id; memcpy(&msg_id, p, 4); p+=4;
    uint16_t total_frags; memcpy(&total_frags, p, 2); p+=2;
    uint16_t frag_idx; memcpy(&frag_idx, p, 2); p+=2;
    unsigned short src_addr[4]; memcpy(src_addr, p, sizeof(unsigned short)*4); p+=sizeof(unsigned short)*4;
    size_t payload_len = (size_t)n - (p - buf);

    // simulate incoming loss (packets just vanish sometimes)
    if ((rand() % 100) < PACKET_LOSS_CHANCE) {
        printf("[CLIENT] simulated incoming drop of frag %u/%u id=%u\n", frag_idx+1, total_frags, msg_id);
        return;
    }

    if (total_frags == 0 || frag_idx >= total_frags) return; // sanity

    reasm *r = find_reasm(msg_id);
    if (!r) {
        r = alloc_reasm(msg_id, src_addr, total_frags);
        if (!r) { fprintf(stderr,"no reasm buf, dropping\n"); return; }
    }

    if (!r->got[frag_idx]) {
        r->frags[frag_idx] = malloc(payload_len);
        if (!r->frags[frag_idx]) return;
        memcpy(r->frags[frag_idx], p, payload_len);
        r->frag_len[frag_idx] = payload_len;
        r->got[frag_idx] = true;
        r->received_count++;
    }

    if (r->received_count == r->total_frags) {
        // full message — assemble and print. this is the juicy part.
        size_t assembled_len;
        char *msg = reassemble_and_consume(r, &assembled_len);
        if (msg) {
            // print incoming message with source — that's the whole point, right?
            printf("\n[INCOMING] from %hu.%hu.%hu.%hu : %s\n> ", src_addr[0],src_addr[1],src_addr[2],src_addr[3], msg);
            fflush(stdout);
            // mark a local state slot as "received" (UI introspection)
            msg_state *st = alloc_state();
            if (st) { st->msg_id = msg_id; st->is_tcp = (proto==1); st->received = true; }
            free(msg);
        }
        // tell server "we got the whole message" so it can notify source (delivery ack)
        if (!send_delivery_ack_to_server(sockfd, servaddr, msg_id, src_addr)) {
            fprintf(stderr,"failed to send delivery ack to server\n");
        }
        free_reasm(r);
    }
}

// server forwarded a DELIVERY_ACK back to us — mark our msg state as sent_successfully
void handle_delivery_ack_from_server(unsigned char *buf, ssize_t n) {
    // layout: [opcode][msgid(4)]
    if ((size_t)n < 1+4) return;
    uint32_t msg_id; memcpy(&msg_id, buf+1, 4);
    msg_state *s = find_state_by_msgid(msg_id);
    if (s) {
        s->sent_successfully = true;
        printf("\n[INFO] server confirmed delivery id=%u  (sent_successfully=true)\n> ", msg_id);
        fflush(stdout);
    }
}

int main(void) {
    srand(time(NULL));

    int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sockfd < 0) { perror("socket failed"); return 1; }

    struct sockaddr_in servaddr;
    memset(&servaddr,0,sizeof(servaddr));
    servaddr.sin_family = AF_INET;
    servaddr.sin_port = htons(SERVER_PORT);
    if (inet_pton(AF_INET, SERVER_IP, &servaddr.sin_addr) != 1) { fprintf(stderr,"inet_pton failed, what the fuck\n"); close(sockfd); return 1; }

    unsigned short my_addr[4] = {0,0,0,0};
    printf("[CLIENT] requesting address...\n");
    if (!dhcp_request_blocking(sockfd, &servaddr, my_addr)) { fprintf(stderr,"dhcp failed\n"); close(sockfd); return 1; }
    printf("[CLIENT] assigned: %hu.%hu.%hu.%hu\n", my_addr[0],my_addr[1],my_addr[2],my_addr[3]);
    printf("[CLIENT] PACKET_LOSS_CHANCE=%d%% BROADCAST=%d.%d.%d.%d\n",
           PACKET_LOSS_CHANCE, BROADCAST_A, BROADCAST_A, BROADCAST_A, BROADCAST_A);

    printf("commands: send | show | renew | help | quit\n");
    char line[512];
    for (;;) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(STDIN_FILENO, &rfds);
        FD_SET(sockfd, &rfds);
        int maxfd = (sockfd > STDIN_FILENO) ? sockfd : STDIN_FILENO;
        int sel = select(maxfd+1, &rfds, NULL, NULL, NULL);
        if (sel < 0) { perror("select"); break; }

        // incoming network: could be a fragment (DELIVER), an ACK (DELIVERY_ACK) or async assign
        if (FD_ISSET(sockfd, &rfds)) {
            unsigned char buf[1536];
            socklen_t slen = sizeof(servaddr);
            ssize_t n = recvfrom(sockfd, buf, sizeof(buf), 0, NULL, &slen);
            if (n <= 0) { if (n<0) perror("recvfrom"); continue; }
            unsigned char opcode = buf[0];
            if (opcode == OPCODE_DELIVER) {
                handle_deliver_fragment(sockfd, &servaddr, buf, n, my_addr);
            } else if (opcode == OPCODE_DELIVERY_ACK) {
                handle_delivery_ack_from_server(buf, n);
            } else if (opcode == OPCODE_DHCP_ASSIGN) {
                // server might reassign us asynchronously (rare), so update address if it happens
                if ((size_t)n >= 1 + sizeof(unsigned short)*4) {
                    unsigned short newaddr[4]; memcpy(newaddr, buf+1, sizeof(newaddr));
                    memcpy(my_addr, newaddr, sizeof(my_addr));
                    printf("\n[CLIENT] got async assign: %hu.%hu.%hu.%hu\n> ", my_addr[0],my_addr[1],my_addr[2],my_addr[3]);
                    fflush(stdout);
                }
            } else {
                // unknown opcode — ignore or log
            }
        }

        // admin / user REPL input
        if (FD_ISSET(STDIN_FILENO, &rfds)) {
            readln(line, sizeof(line));
            if (line[0]=='\0') continue;
            if (strcmp(line,"quit")==0) { printf("[CLIENT] quit\n"); break; }
            if (strcmp(line,"help")==0) {
                printf("send - send a message (dest & protocol)\nshow - print my address\nrenew - ask server for new address\nhelp - this\nquit - exit\n");
                continue;
            }
            if (strcmp(line,"show")==0) { printf("[CLIENT] my address: %hu.%hu.%hu.%hu\n", my_addr[0],my_addr[1],my_addr[2],my_addr[3]); continue; }
            if (strcmp(line,"renew")==0) {
                printf("[CLIENT] renewing...\n");
                unsigned short newaddr[4];
                if (dhcp_request_blocking(sockfd, &servaddr, newaddr)) {
                    memcpy(my_addr, newaddr, sizeof(my_addr));
                    printf("[CLIENT] new: %hu.%hu.%hu.%hu\n", my_addr[0], my_addr[1], my_addr[2], my_addr[3]);
                } else printf("renew failed\n");
                continue;
            }
            if (strcmp(line,"send")==0) {
                char dstline[64], protoline[16];
                unsigned short dst[4];
                printf("destination (a.b.c.d or 'me' or 'broadcast'): "); readln(dstline, sizeof(dstline));
                if (strcmp(dstline,"me")==0) memcpy(dst, my_addr, sizeof(my_addr));
                else if (strcmp(dstline,"broadcast")==0 || strcmp(dstline,"all")==0) {
                    unsigned short b[4] = BROADCAST_ADDR;
                    memcpy(dst, b, sizeof(b));
                } else if (!parse_dot_addr(dstline, dst)) { printf("bad address\n"); continue; }
                printf("protocol (tcp/udp): "); readln(protoline, sizeof(protoline));
                bool use_tcp = (strcmp(protoline,"tcp")==0);

                char payload[4096];
                printf("message: "); readln(payload, sizeof(payload));
                size_t L = strlen(payload);
                if (L==0) { printf("empty\n"); continue; }

                uint32_t msg_id = gen_msg_id();
                msg_state *st = alloc_state();
                if (!st) { printf("too many messages in flight\n"); continue; }
                st->msg_id = msg_id; st->is_tcp = use_tcp; st->sent = false; st->sent_successfully = false; st->received = false;

                // fragmentation loop — split into FRAG_PAYLOAD chunks
                uint16_t total_frags = (uint16_t)((L + (FRAG_PAYLOAD - 1)) / FRAG_PAYLOAD);
                if (total_frags == 0) total_frags = 1;
                for (uint16_t frag_idx=0; frag_idx<total_frags; frag_idx++) {
                    size_t off = frag_idx * FRAG_PAYLOAD;
                    size_t this_len = ((off + FRAG_PAYLOAD) <= L) ? FRAG_PAYLOAD : (L - off);
                    const void *ptr = payload + off;
                    unsigned char proto_flag = use_tcp ? 1 : 0;
                    bool ok = send_fragment_to_server(sockfd, &servaddr, proto_flag, msg_id, total_frags, frag_idx, my_addr, dst, ptr, this_len);
                    if (!ok) {
                        printf("failed to send frag %u\n", frag_idx);
                    }
                }
                st->sent = true;
                printf("[CLIENT] sent %u fragments (id=%u) proto=%s (sent=true)\n", total_frags, msg_id, use_tcp ? "TCP":"UDP");
                if (!use_tcp) {
                    // UDP: best-effort, mark success locally (this is the "I sent it and moved on" behavior)
                    st->sent_successfully = true;
                    printf("[CLIENT] UDP: marking sent_successfully=true (best-effort)\n");
                }
                continue;
            }
            printf("[CLIENT] unknown cmd '%s'\n", line);
        }
    } // main loop

    close(sockfd);
    return 0;
}
