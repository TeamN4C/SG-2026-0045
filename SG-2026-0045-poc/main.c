#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/sysctl.h>
#include <unistd.h>
#include <uuid/uuid.h>

typedef struct channel *channel_t;
typedef struct channel_attr *channel_attr_t;
extern channel_attr_t os_channel_attr_create(void);
extern int os_channel_attr_set_key(channel_attr_t, const void *, uint32_t);
extern int os_channel_attr_set(channel_attr_t, int, uint64_t);
extern void os_channel_attr_destroy(channel_attr_t);
extern channel_t os_channel_create_extended(const uuid_t, uint16_t, int,
                                            uint32_t, channel_attr_t);
extern void os_channel_destroy(channel_t);

#define BIOCSETIF_LOCAL _IOW('B', 108, struct ifreq)
#define BIOCSHDRCMPLT_LOCAL _IOW('B', 117, unsigned int)
#define SIOCAIFADDR_LOCAL _IOW('i', 26, struct in_aliasreq_local)
#define SIOCGIFNEXUS_LOCAL _IOWR('i', 195, struct if_nexusreq_local)
#define IF_FAKE_S_CMD_SET_PEER 1

extern int __nexus_set_opt(int, uint32_t, const void *, uint32_t);

struct if_nexusreq_local {
    char name[IFNAMSIZ];
    uint64_t flags;
    uuid_t netif;
    uuid_t flowswitch;
    uint64_t reserved[5];
};
_Static_assert(sizeof(struct if_nexusreq_local) == 96, "SIOCGIFNEXUS ABI");

struct flow_demux_pattern_local {
    uint16_t offset, len;
    uint8_t mask[32], value[32];
};
struct nx_flow_req_local {
    uint16_t nx_port, ethertype;
    uint8_t etheraddr[6];
    union {
        struct sockaddr sa;
        struct sockaddr_in sin;
        struct sockaddr_in6 sin6;
    } saddr, daddr;
    uint8_t ip_protocol, transport_protocol;
    uint32_t flags;
    uuid_t flow_uuid;
    uint32_t svc_class;
    uuid_t euuid;
    uint32_t policy_id, skip_policy_id;
    int32_t epid;
    uint32_t flowadv_idx;
    uuid_t bind_key;
    uint64_t qset_id;
    uuid_t parent_flow_uuid;
    uint8_t demux_count;
    struct flow_demux_pattern_local demux[4];
    uint32_t flowid;
    uint8_t opaque[80];
};
struct nx_cfg_req_local {
    uuid_t nx_uuid;
    int32_t command;
    uint32_t request_length;
    uintptr_t request;
};
_Static_assert(sizeof(struct nx_flow_req_local) == 528, "nx_flow_req ABI");
_Static_assert(sizeof(struct nx_cfg_req_local) == 32, "nx_cfg_req ABI");

struct if_fake_req_local {
    uint64_t reserved[4];
    union {
        char buf[128];
        char peer_name[IFNAMSIZ];
    } u;
};
struct in_aliasreq_local {
    char name[IFNAMSIZ];
    struct sockaddr_in addr, dstaddr, mask;
};
_Static_assert(sizeof(struct in_aliasreq_local) == 64, "IPv4 alias ioctl ABI");

static int set_up(const char *name) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq req = {0};
    snprintf(req.ifr_name, sizeof(req.ifr_name), "%s", name);
    int rc = fd < 0 ? -1 : ioctl(fd, SIOCGIFFLAGS, &req);
    if (rc == 0) {
        req.ifr_flags |= IFF_UP;
        rc = ioctl(fd, SIOCSIFFLAGS, &req);
    }
    if (fd >= 0)
        close(fd);
    return rc;
}

static int create_feth(const char *name) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq req = {0};
    snprintf(req.ifr_name, sizeof(req.ifr_name), "%s", name);
    int rc = fd < 0 ? -1 : ioctl(fd, SIOCIFCREATE, &req);
    if (fd >= 0)
        close(fd);
    return rc == 0 ? set_up(name) : -1;
}

static int pair_feth(const char *name, const char *peer) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifdrv req = {0};
    struct if_fake_req_local payload = {0};
    snprintf(req.ifd_name, sizeof(req.ifd_name), "%s", name);
    snprintf(payload.u.peer_name, sizeof(payload.u.peer_name), "%s", peer);
    req.ifd_cmd = IF_FAKE_S_CMD_SET_PEER;
    req.ifd_len = sizeof(payload);
    req.ifd_data = &payload;
    int rc = fd < 0 ? -1 : ioctl(fd, SIOCSDRVSPEC, &req);
    if (fd >= 0)
        close(fd);
    return rc;
}

static int set_ipv4(const char *name) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct in_aliasreq_local req = {0};
    snprintf(req.name, sizeof(req.name), "%s", name);
    req.addr.sin_len = req.dstaddr.sin_len = req.mask.sin_len =
        sizeof(struct sockaddr_in);
    req.addr.sin_family = req.dstaddr.sin_family = req.mask.sin_family =
        AF_INET;
    if (inet_pton(AF_INET, "192.0.2.2", &req.addr.sin_addr) != 1 ||
        inet_pton(AF_INET, "192.0.2.1", &req.dstaddr.sin_addr) != 1 ||
        inet_pton(AF_INET, "255.255.255.0", &req.mask.sin_addr) != 1) {
        if (fd >= 0)
            close(fd);
        return -1;
    }
    int rc = fd < 0 ? -1 : ioctl(fd, SIOCAIFADDR_LOCAL, &req);
    if (fd >= 0)
        close(fd);
    return rc;
}

static int open_bpf(const char *name) {
    for (unsigned i = 0; i < 32; ++i) {
        char path[32];
        snprintf(path, sizeof(path), "/dev/bpf%u", i);
        int fd = open(path, O_RDWR);
        if (fd < 0 && errno == EBUSY)
            continue;
        if (fd < 0)
            return -1;
        struct ifreq req = {0};
        unsigned one = 1;
        snprintf(req.ifr_name, sizeof(req.ifr_name), "%s", name);
        if (ioctl(fd, BIOCSETIF_LOCAL, &req) == 0 &&
            ioctl(fd, BIOCSHDRCMPLT_LOCAL, &one) == 0)
            return fd;
        close(fd);
        return -1;
    }
    errno = EBUSY;
    return -1;
}

static uint32_t sum_words(uint32_t sum, const uint8_t *data, size_t length) {
    for (size_t i = 0; i < length; i += 2) {
        sum += (uint32_t)data[i] << 8;
        if (i + 1 < length)
            sum += data[i + 1];
    }
    return sum;
}

static uint16_t finish_sum(uint32_t sum) {
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

static size_t make_frame(uint8_t frame[134], int boundary) {
    const size_t ip_hlen = 60;
    const size_t tcp_hlen = boundary ? 60 : 52;
    const size_t frame_len = 14 + ip_hlen + tcp_hlen;
    uint8_t *ip = frame + 14;
    uint8_t *tcp = ip + ip_hlen;
    memset(frame, 0, 134);
    memset(frame, 0xff, 6);
    const uint8_t source_mac[6] = {2, 0, 0, 0, 0, 2};
    memcpy(frame + 6, source_mac, 6);
    frame[12] = 0x08;
    frame[13] = 0x00;
    ip[0] = 0x4f;
    ip[2] = 0;
    ip[3] = (uint8_t)(ip_hlen + tcp_hlen);
    ip[6] = 0x40;
    ip[8] = 64;
    ip[9] = IPPROTO_TCP;
    inet_pton(AF_INET, "192.0.2.1", ip + 12);
    inet_pton(AF_INET, "192.0.2.2", ip + 16);
    memset(ip + 20, 1, 40);
    uint16_t checksum = finish_sum(sum_words(0, ip, ip_hlen));
    ip[10] = (uint8_t)(checksum >> 8);
    ip[11] = (uint8_t)checksum;
    tcp[0] = 0x7a;
    tcp[1] = 0x69; // remote port 31337
    tcp[2] = 0x9c;
    tcp[3] = 0x40; // local port 40000
    tcp[4] = 0x11;
    tcp[5] = 0x24;
    tcp[7] = 1;
    tcp[12] = (uint8_t)((tcp_hlen / 4) << 4);
    tcp[13] = 0x12; // SYN|ACK
    tcp[14] = 0x20;
    memset(tcp + 20, 1, tcp_hlen - 20);
    uint32_t sum = sum_words(0, ip + 12, 8);
    const uint8_t pseudo[4] = {0, IPPROTO_TCP, 0, (uint8_t)tcp_hlen};
    sum = sum_words(sum, pseudo, sizeof(pseudo));
    sum = sum_words(sum, tcp, tcp_hlen);
    checksum = finish_sum(sum);
    tcp[16] = (uint8_t)(checksum >> 8);
    tcp[17] = (uint8_t)checksum;
    return frame_len;
}

// NECP path: the FlowSwitch netagent asks the kernel to add a tracked flow.
#define SIOCGIFAGENTIDS_LOCAL _IOWR('i', 167, struct if_agentidsreq_local)
#define NECP_ACTION_ADD 1
#define NECP_ACTION_COPY_RESULT 4
#define NECP_ACTION_ADD_FLOW 17
#define NECP_PARAM_BOUND_INTERFACE 9
#define NECP_PARAM_IP_PROTOCOL 11
#define NECP_PARAM_LOCAL_ENDPOINT 200
#define NECP_PARAM_REMOTE_ENDPOINT 201
#define NECP_PARAM_TRANSPORT_PROTOCOL 221
#define NECP_RESULT_INTERFACE_OPTION 9

extern int necp_open(int);
extern int necp_client_action(int, uint32_t, uuid_t, size_t, uint8_t *, size_t);

struct if_agentidsreq_local {
    char name[IFNAMSIZ];
    uint32_t count;
    uuid_t *uuids;
};
struct necp_endpoint_local {
    union {
        struct sockaddr sa;
        struct sockaddr_in sin;
        struct sockaddr_in6 sin6;
    } u;
};
struct necp_add_flow_local {
    uuid_t agent_uuid;
    uuid_t registration_id;
    uint16_t flags;
    uint16_t stats_request_count;
} __attribute__((packed));
_Static_assert(sizeof(struct if_agentidsreq_local) == 32, "if_agentidsreq ABI");
_Static_assert(sizeof(struct necp_endpoint_local) == 28, "necp endpoint ABI");
_Static_assert(sizeof(struct necp_add_flow_local) == 36, "necp add flow ABI");

static int append_tlv(uint8_t *out, size_t *used, size_t cap, uint8_t type,
                      const void *value, uint32_t len) {
    if (*used > cap || cap - *used < 5U + len)
        return -1;
    out[(*used)++] = type;
    memcpy(out + *used, &len, sizeof(len));
    *used += sizeof(len);
    memcpy(out + *used, value, len);
    *used += len;
    return 0;
}

static void print_uuid(const char *label, const uuid_t uuid) {
    char string[37];
    uuid_unparse_lower(uuid, string);
    printf("%s=%s\n", label, string);
}

static int find_option(const uint8_t *result, size_t length, uuid_t agent) {
    for (size_t off = 0; off + 5 <= length;) {
        uint32_t len;
        memcpy(&len, result + off + 1, sizeof(len));
        if (len > length - off - 5)
            break;
        if (result[off] == NECP_RESULT_INTERFACE_OPTION && len >= 24) {
            uint32_t ifindex;
            memcpy(&ifindex, result + off + 5, sizeof(ifindex));
            printf("necp_option_ifindex=%u\n", ifindex);
            if (ifindex == if_nametoindex("feth71")) {
                memcpy(agent, result + off + 5 + 8, sizeof(uuid_t));
                print_uuid("necp_option_agent", agent);
                return 0;
            }
        }
        off += 5 + len;
    }
    return -1;
}

static void dump_tlvs(const uint8_t *bytes, size_t size, int depth) {
    for (size_t offset = 0; offset + 5 <= size;) {
        uint8_t type = bytes[offset];
        uint32_t length;
        memcpy(&length, bytes + offset + 1, sizeof(length));
        if (length > size - offset - 5) {
            printf("tlv_bad depth=%d offset=%zu length=%u\n", depth, offset,
                   length);
            return;
        }
        const uint8_t *value = bytes + offset + 5;
        printf("tlv depth=%d type=%u length=%u\n", depth, type, length);
        if (depth == 0 && type == 11) {
            dump_tlvs(value, length, depth + 1);
        } else if (depth == 1 && type == 7 && length >= 4) {
            uint32_t flags;
            memcpy(&flags, value, sizeof(flags));
            printf("flow_flags=%#x assigned=%d viable=%d\n", flags,
                   (flags & 0x40) != 0, (flags & 0x80) != 0);
        } else if (depth == 1 && type == 16 && length >= 16) {
            uuid_t id;
            memcpy(id, value, sizeof(id));
            print_uuid("flow_id", id);
        } else if (depth == 1 && type == 100 && length >= 16) {
            uuid_t id;
            memcpy(id, value, sizeof(id));
            print_uuid("flow_nexus", id);
        } else if (depth == 1 && (type == 200 || type == 201) &&
                   length >= sizeof(struct sockaddr_in)) {
            struct sockaddr_in addr;
            char string[INET_ADDRSTRLEN];
            memcpy(&addr, value, sizeof(addr));
            inet_ntop(AF_INET, &addr.sin_addr, string, sizeof(string));
            printf("flow_endpoint type=%u family=%u addr=%s port=%u\n", type,
                   addr.sin_family, string, ntohs(addr.sin_port));
        }
        offset += 5 + length;
    }
}

static int extract_channel(const uint8_t *bytes, size_t size, uuid_t nexus,
                           uint16_t *port, uint8_t key[16]) {
    const uint8_t *flow = NULL;
    size_t flow_size = 0;
    for (size_t off = 0; off + 5 <= size;) {
        uint32_t len;
        memcpy(&len, bytes + off + 1, 4);
        if (len > size - off - 5)
            return -1;
        if (bytes[off] == 11) {
            flow = bytes + off + 5;
            flow_size = len;
            break;
        }
        off += 5 + len;
    }
    if (flow == NULL)
        return -1;
    unsigned found = 0;
    for (size_t off = 0; off + 5 <= flow_size;) {
        uint32_t len;
        memcpy(&len, flow + off + 1, 4);
        if (len > flow_size - off - 5)
            return -1;
        const uint8_t *value = flow + off + 5;
        if (flow[off] == 100 && len == 16) {
            memcpy(nexus, value, 16);
            found |= 1;
        } else if (flow[off] == 101 && len == 2) {
            memcpy(port, value, 2);
            found |= 2;
        } else if (flow[off] == 102 && len == 16) {
            memcpy(key, value, 16);
            found |= 4;
        }
        off += 5 + len;
    }
    return found == 7 ? 0 : -1;
}

int main(int argc, char **argv) {
    if (argc != 2 ||
        (strcmp(argv[1], "diag") != 0 && strcmp(argv[1], "control") != 0 &&
         strcmp(argv[1], "boundary") != 0)) {
        fprintf(stderr, "usage: %s diag|control|boundary\n", argv[0]);
        return 64;
    }
    alarm(30);
    int mode = 1, nxattach = 1;
    int rc =
        sysctlbyname("net.link.fake.bsd_mode", NULL, NULL, &mode, sizeof(mode));
    printf("set_bsd_mode=%d errno=%d\n", rc, rc < 0 ? errno : 0);
    if (rc != 0)
        return 5;
    rc = sysctlbyname("net.link.fake.nxattach", NULL, NULL, &nxattach,
                      sizeof(nxattach));
    printf("set_nxattach=%d errno=%d\n", rc, rc < 0 ? errno : 0);
    if (rc != 0)
        return 6;
    if (create_feth("feth71") != 0 || create_feth("feth72") != 0 ||
        pair_feth("feth71", "feth72") != 0 || set_ipv4("feth71") != 0) {
        perror("feth/IPv4 setup");
        return 1;
    }
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("socket");
        return 2;
    }
    uuid_t agents[64] = {{0}};
    struct if_agentidsreq_local ar = {0};
    snprintf(ar.name, sizeof(ar.name), "feth71");
    ar.uuids = agents;
    rc = ioctl(sock, SIOCGIFAGENTIDS_LOCAL, &ar);
    printf("get_agents=%d errno=%d count=%u\n", rc, rc < 0 ? errno : 0,
           ar.count);
    if (rc != 0 || ar.count > 64)
        return 7;
    for (uint32_t i = 0; i < ar.count; ++i)
        print_uuid("if_agent", agents[i]);

    uint8_t params[256] = {0};
    size_t used = 0;
    const char bound[] = "feth71";
    uint8_t protocol = IPPROTO_TCP;
    struct necp_endpoint_local local = {0}, remote = {0};
    local.u.sin.sin_len = remote.u.sin.sin_len = sizeof(struct sockaddr_in);
    local.u.sin.sin_family = remote.u.sin.sin_family = AF_INET;
    local.u.sin.sin_port = htons(40000);
    remote.u.sin.sin_port = htons(31337);
    inet_pton(AF_INET, "192.0.2.2", &local.u.sin.sin_addr);
    inet_pton(AF_INET, "192.0.2.1", &remote.u.sin.sin_addr);
    if (append_tlv(params, &used, sizeof(params), NECP_PARAM_BOUND_INTERFACE,
                   bound, sizeof(bound)) != 0 ||
        append_tlv(params, &used, sizeof(params), NECP_PARAM_IP_PROTOCOL,
                   &protocol, sizeof(protocol)) != 0 ||
        append_tlv(params, &used, sizeof(params), NECP_PARAM_TRANSPORT_PROTOCOL,
                   &protocol, sizeof(protocol)) != 0 ||
        append_tlv(params, &used, sizeof(params), NECP_PARAM_LOCAL_ENDPOINT,
                   &local, sizeof(local)) != 0 ||
        append_tlv(params, &used, sizeof(params), NECP_PARAM_REMOTE_ENDPOINT,
                   &remote, sizeof(remote)) != 0)
        return 8;
    int necp = necp_open(0);
    printf("necp_open=%d errno=%d\n", necp, necp < 0 ? errno : 0);
    if (necp < 0)
        return 9;
    uuid_t client = {0};
    rc = necp_client_action(necp, NECP_ACTION_ADD, client, sizeof(client),
                            params, used);
    printf("necp_add=%d errno=%d params=%zu\n", rc, rc < 0 ? errno : 0, used);
    if (rc < 0)
        return 10;
    print_uuid("necp_client", client);
    uint8_t result[8192] = {0};
    rc = necp_client_action(necp, NECP_ACTION_COPY_RESULT, client,
                            sizeof(client), result, sizeof(result));
    printf("necp_result=%d errno=%d\n", rc, rc < 0 ? errno : 0);
    uuid_t selected = {0};
    if (rc <= 0 || find_option(result, (size_t)rc, selected) != 0) {
        puts("necp_no_feth_option");
        return 11;
    }
    struct necp_add_flow_local flow = {0};
    uuid_copy(flow.agent_uuid, selected);
    flow.flags = 1; // NECP_CLIENT_FLOW_FLAGS_ALLOW_NEXUS
    rc = necp_client_action(necp, NECP_ACTION_ADD_FLOW, client, sizeof(client),
                            (uint8_t *)&flow, sizeof(flow));
    printf("necp_add_flow=%d errno=%d\n", rc, rc < 0 ? errno : 0);
    fflush(stdout);
    if (rc < 0)
        return 12;
    print_uuid("necp_registration", flow.registration_id);
    memset(result, 0, sizeof(result));
    rc = necp_client_action(necp, NECP_ACTION_COPY_RESULT, client,
                            sizeof(client), result, sizeof(result));
    printf("necp_result_after_flow=%d errno=%d\n", rc, rc < 0 ? errno : 0);
    if (rc > 0)
        dump_tlvs(result, (size_t)rc, 0);
    fflush(stdout);
    uuid_t nexus = {0};
    uint16_t port = 0;
    uint8_t key[16] = {0};
    if (rc <= 0 ||
        extract_channel(result, (size_t)rc, nexus, &port, key) != 0) {
        puts("channel_assignment_missing");
        return 15;
    }
    print_uuid("channel_nexus", nexus);
    printf("channel_port=%u\n", port);
    channel_attr_t attr = os_channel_attr_create();
    printf("channel_attr=%d errno=%d\n", attr != NULL,
           attr == NULL ? errno : 0);
    if (attr == NULL)
        return 16;
    int key_rc = os_channel_attr_set_key(attr, key, sizeof(key));
    printf("channel_set_key=%d errno=%d\n", key_rc, key_rc < 0 ? errno : 0);
    if (key_rc != 0)
        return 17;
    int pool_rc =
        os_channel_attr_set(attr, 24, 1); // CHANNEL_ATTR_USER_PACKET_POOL
    printf("channel_user_pool=%d errno=%d\n", pool_rc, pool_rc < 0 ? errno : 0);
    if (pool_rc != 0)
        return 19;
    channel_t channel =
        os_channel_create_extended(nexus, port, 0, UINT32_MAX, attr);
    printf("channel_create=%d errno=%d\n", channel != NULL,
           channel == NULL ? errno : 0);
    fflush(stdout);
    os_channel_attr_destroy(attr);
    if (channel == NULL)
        return 18;
    if (strcmp(argv[1], "diag") == 0) {
        os_channel_destroy(channel);
        return 0;
    }
    int bpf = open_bpf("feth72");
    if (bpf < 0) {
        perror("BPF");
        return 13;
    }
    uint8_t frame[134];
    int boundary = strcmp(argv[1], "boundary") == 0;
    size_t length = make_frame(frame, boundary);
    printf("mode=%s frame=%zu\n", argv[1], length);
    fflush(stdout);
    ssize_t count = write(bpf, frame, length);
    printf("bpf_write=%zd errno=%d\n", count, count < 0 ? errno : 0);
    fflush(stdout);
    sleep(1);
    close(bpf);
    os_channel_destroy(channel);
    close(necp);
    close(sock);
    return count == (ssize_t)length ? 0 : 14;
}
