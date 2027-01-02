#define TLS_RECORD_TAG_SIZE 24

struct ssl_ptr_key {
    __u64 ptr;
    __u32 pid;
    __u32 pad;
};

struct ssl_conn {
    __u64 fd;
    __u64 timestamp;
};

struct tls_prefix_key {
    __u64 tag;
    __u32 pid;
    __u32 pad;
};

struct tls_prefix_val {
    __u64 ssl;
    __u64 wbio;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(key_size, sizeof(struct ssl_ptr_key));
    __uint(value_size, sizeof(__u64));
    __uint(max_entries, 32768);
} bio_to_ssl SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(key_size, sizeof(struct tls_prefix_key));
    __uint(value_size, sizeof(struct tls_prefix_val));
    __uint(max_entries, 8192);
} tls_prefix_to_ssl SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(key_size, sizeof(struct ssl_ptr_key));
    __uint(value_size, sizeof(struct ssl_conn));
    __uint(max_entries, 32768);
} ssl_to_fd SEC(".maps");

static __always_inline __u64 tls_record_tag(const char *buf, __u64 size) {
    if (size < TLS_RECORD_TAG_SIZE) {
        return 0;
    }
    __u64 head[3];
    if (bpf_probe_read(head, sizeof(head), buf)) {
        return 0;
    }
    __u8 type = head[0], major = head[0] >> 8, minor = head[0] >> 16;
    if (type < 20 || type > 23 || major != 3 || minor > 4) {
        return 0;
    }
    __u32 frag_len = (((__u32)((head[0] >> 24) & 0xff)) << 8) | ((__u32)((head[0] >> 32) & 0xff));
    if (frag_len < TLS_RECORD_TAG_SIZE - 5) {
        return 0;
    }
    return head[0] ^ (head[1] << 17 | head[1] >> 47) ^ (head[2] << 31 | head[2] >> 33);
}

static __always_inline void tls_prefix_try_bind(struct connection_id cid, struct connection *conn, const char *payload, __u64 size) {
    if (!bpf_map_lookup_elem(&tls_bio_pids, &cid.pid)) {
        return;
    }
    __u64 tag = tls_record_tag(payload, size);
    if (!tag) {
        return;
    }
    struct tls_prefix_key key = {.tag = tag, .pid = cid.pid};
    struct tls_prefix_val *val = bpf_map_lookup_elem(&tls_prefix_to_ssl, &key);
    if (!val) {
        return;
    }
    __u64 ssl = val->ssl;
    __u64 wbio = val->wbio;
    bpf_map_delete_elem(&tls_prefix_to_ssl, &key);

    struct ssl_ptr_key sk = {.ptr = ssl, .pid = cid.pid};
    struct ssl_conn sc = {.fd = cid.fd, .timestamp = conn->timestamp};
    bpf_map_update_elem(&ssl_to_fd, &sk, &sc, BPF_ANY);

    __u64 bound = 0;
    sk.ptr = wbio;
    bpf_map_update_elem(&bio_to_ssl, &sk, &bound, BPF_ANY);
    conn->is_tls_bound = 1;
}
