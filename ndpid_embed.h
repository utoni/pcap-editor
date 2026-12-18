#ifndef NDPID_EMBED_H
#define NDPID_EMBED_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Runs the embedded nDPId on a PCAP file and blocks until the whole file is processed.
 * Every JSON message is written to `out_fd` (usually the write end of a pipe) as nDPId would
 * send it to a collector socket: five decimal digits of length followed by the JSON line.
 * `out_fd` is closed before returning. Only one instance may run at a time.
 * Returns 0 on success.
 */
int ndpid_embed_run(const char *pcap_file, int out_fd);

#ifdef __cplusplus
}
#endif

#endif
