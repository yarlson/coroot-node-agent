SEC("uprobe/openssl_SSL_set_bio")
int openssl_SSL_set_bio(struct pt_regs *ctx) {
    __u64 ssl = PT_REGS_PARM1(ctx);
    __u64 rbio = PT_REGS_PARM2(ctx);
    __u64 wbio = PT_REGS_PARM3(ctx);
    if (!ssl) {
        return 0;
    }
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    struct ssl_ptr_key k = {.ptr = ssl, .pid = pid};
    if (rbio != wbio && wbio) {
        struct ssl_conn zero = {};
        bpf_map_update_elem(&ssl_to_fd, &k, &zero, BPF_ANY);
        k.ptr = wbio;
        bpf_map_update_elem(&bio_to_ssl, &k, &ssl, BPF_ANY);
        __u8 one = 1;
        bpf_map_update_elem(&tls_bio_pids, &pid, &one, BPF_ANY);
    } else if (bpf_map_lookup_elem(&tls_bio_pids, &pid)) {
        bpf_map_delete_elem(&ssl_to_fd, &k);
    }
    return 0;
}

SEC("uprobe/openssl_SSL_free")
int openssl_SSL_free(struct pt_regs *ctx) {
    __u64 ssl = PT_REGS_PARM1(ctx);
    if (!ssl) {
        return 0;
    }
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (!bpf_map_lookup_elem(&tls_bio_pids, &pid)) {
        return 0;
    }
    struct ssl_ptr_key k = {.ptr = ssl, .pid = pid};
    bpf_map_delete_elem(&ssl_to_fd, &k);
    return 0;
}

SEC("uprobe/openssl_BIO_write")
int openssl_BIO_write(struct pt_regs *ctx) {
    int len = (int)PT_REGS_PARM3(ctx);
    if (len < TLS_RECORD_TAG_SIZE) {
        return 0;
    }
    __u64 bio = PT_REGS_PARM1(ctx);
    const char *buf = (const char *)PT_REGS_PARM2(ctx);
    if (!bio || !buf) {
        return 0;
    }
    __u64 tid = bpf_get_current_pid_tgid();
    __u32 pid = tid >> 32;

    __u64 ssl = 0;
    {
        struct ssl_ptr_key k = {.ptr = bio, .pid = pid};
        __u64 *ssl_ptr = bpf_map_lookup_elem(&bio_to_ssl, &k);
        if (ssl_ptr) {
            ssl = *ssl_ptr;
            if (!ssl) {
                return 0;
            }
        } else {
            struct ssl_args *pending = bpf_map_lookup_elem(&ssl_pending, &tid);
            if (!pending || pending->is_read || !pending->ssl) {
                return 0;
            }
            ssl = pending->ssl;
            bpf_map_delete_elem(&ssl_pending, &tid);
            bpf_map_update_elem(&bio_to_ssl, &k, &ssl, BPF_ANY);
            k.ptr = ssl;
            {
                struct ssl_conn zero = {};
                bpf_map_update_elem(&ssl_to_fd, &k, &zero, BPF_ANY);
            }
            {
                __u32 p = pid;
                __u8 one = 1;
                bpf_map_update_elem(&tls_bio_pids, &p, &one, BPF_ANY);
            }
        }
    }

    __u64 tag = tls_record_tag(buf, TLS_RECORD_TAG_SIZE);
    if (!tag) {
        return 0;
    }
    struct tls_prefix_key key = {.tag = tag, .pid = pid};
    struct tls_prefix_val val = {.ssl = ssl, .wbio = bio};
    bpf_map_update_elem(&tls_prefix_to_ssl, &key, &val, BPF_ANY);
    return 0;
}

UPROBE_NO_PREEMPT(openssl_SSL_write_enter) {
    char *buf = (char *)PT_REGS_PARM2(ctx);
    int len = (int)PT_REGS_PARM3(ctx);
    if (!buf || len <= 0) {
        return 0;
    }
    __u64 ssl = PT_REGS_PARM1(ctx);
    __u64 tid = bpf_get_current_pid_tgid();
    __u32 pid = tid >> 32;

    if (bpf_map_lookup_elem(&tls_bio_pids, &pid)) {
        struct ssl_ptr_key k = {.ptr = ssl, .pid = pid};
        struct ssl_conn *sc = bpf_map_lookup_elem(&ssl_to_fd, &k);
        if (sc) {
            if (!sc->fd) {
                return 0;
            }
            struct connection_id cid = {};
            cid.pid = pid;
            cid.fd = sc->fd;
            struct connection *conn = bpf_map_lookup_elem(&active_connections, &cid);
            if (!conn || conn->timestamp != sc->timestamp) {
                return 0;
            }
            if (conn->is_inbound) {
                return handle_response(ctx, cid, conn, 1, buf, (__u64)len, (__u64)len);
            }
            return handle_request(ctx, cid, conn, 1, buf, (__u64)len, (__u64)len);
        }
    }

    struct ssl_args args = {};
    args.buf = buf;
    args.size = (__u64)len;
    args.ssl = ssl;
    args.is_read = 0;
    bpf_map_update_elem(&ssl_pending, &tid, &args, BPF_ANY);
    return 0;
}

static __always_inline int openssl_read_enter_common(struct pt_regs *ctx, __u64 *ret_ptr) {
    __u64 ssl = PT_REGS_PARM1(ctx);
    char *buf = (char *)PT_REGS_PARM2(ctx);
    __u64 tid = bpf_get_current_pid_tgid();
    __u64 fd = 0;
    __u64 conn_ts = 0;
    {
        __u32 pid = tid >> 32;
        if (bpf_map_lookup_elem(&tls_bio_pids, &pid)) {
            struct ssl_ptr_key k = {.ptr = ssl, .pid = pid};
            struct ssl_conn *sc = bpf_map_lookup_elem(&ssl_to_fd, &k);
            if (sc) {
                if (!sc->fd) {
                    return 0;
                }
                fd = sc->fd;
                conn_ts = sc->timestamp;
            }
        }
    }
    struct ssl_args args = {};
    args.buf = buf;
    args.conn_timestamp = conn_ts;
    args.fd = fd;
    args.ret_ptr = ret_ptr;
    args.is_read = 1;
    bpf_map_update_elem(&ssl_pending, &tid, &args, BPF_ANY);
    return 0;
}

SEC("uprobe/openssl_SSL_read_enter")
int openssl_SSL_read_enter(struct pt_regs *ctx) {
    return openssl_read_enter_common(ctx, 0);
}

SEC("uprobe/openssl_SSL_read_ex_enter")
int openssl_SSL_read_ex_enter(struct pt_regs *ctx) {
    return openssl_read_enter_common(ctx, (__u64 *)PT_REGS_PARM4(ctx));
}

UPROBE_NO_PREEMPT(openssl_SSL_read_exit) {
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    if ((int)PT_REGS_RC(ctx) <= 0) {
        bpf_map_delete_elem(&ssl_pending, &pid_tgid);
        return 0;
    }
    struct ssl_args *args = bpf_map_lookup_elem(&ssl_pending, &pid_tgid);
    if (!args || !args->is_read) {
        bpf_map_delete_elem(&ssl_pending, &pid_tgid);
        return 0;
    }
    __u64 fd = args->fd;
    __u64 conn_ts = args->conn_timestamp;
    if (!fd) {
        __u64 *last = bpf_map_lookup_elem(&ssl_last_fd, &pid_tgid);
        if (last) {
            fd = *last;
        }
        if (!fd) {
            bpf_map_delete_elem(&ssl_pending, &pid_tgid);
            return 0;
        }
    }
    char *buf = args->buf;
    __u64 *ret_ptr = args->ret_ptr;
    bpf_map_delete_elem(&ssl_pending, &pid_tgid);

    int ret = (int)PT_REGS_RC(ctx);
    if (ret <= 0) {
        return 0;
    }
    __u64 size = (__u64)ret;
    if (ret_ptr) {
        if (bpf_probe_read(&size, sizeof(size), (void *)ret_ptr) || (__s64)size <= 0) {
            return 0;
        }
    }

    __u32 pid = pid_tgid >> 32;
    struct connection_id cid = {};
    cid.pid = pid;
    cid.fd = fd;
    struct connection *conn = bpf_map_lookup_elem(&active_connections, &cid);
    if (!conn) {
        if (conn_ts) {
            return 0;
        }
        struct connection new_conn = {};
        new_conn.timestamp = bpf_ktime_get_ns();
        new_conn.is_inbound = 1;
        bpf_map_update_elem(&active_connections, &cid, &new_conn, BPF_NOEXIST);
        conn = bpf_map_lookup_elem(&active_connections, &cid);
        if (!conn) {
            return 0;
        }
    } else if (conn_ts && conn->timestamp != conn_ts) {
        return 0;
    }

    if (conn->is_inbound) {
        return handle_request(ctx, cid, conn, 1, buf, size, size);
    }
    return handle_response(ctx, cid, conn, 1, buf, size, size);
}
