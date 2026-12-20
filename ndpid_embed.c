/*
 * nDPId compiled as part of pcap-editor (NO_MAIN). The upstream sources are included
 * like nDPId-test does, so the static state and helper functions are reachable here.
 */
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <unistd.h>

#define NO_MAIN 1
#include "utils.c"
#include "nio.c"
/* nDPId.c fills version/ndpi_version only without NO_MAIN; its main() is renamed so it is not exported. */
#undef NO_MAIN
#define main nDPId_upstream_main
#include "nDPId.c"
#undef main

#include "ndpid_embed.h"

static pthread_mutex_t ndpid_embed_mutex = PTHREAD_MUTEX_INITIALIZER;

/* set_config_defaults() and set_cmdarg_string() duplicate strings that upstream never frees, as nDPId exits anyway. */
static void free_cmdarg_string(struct cmdarg * const ca)
{
    free(ca->string.value);
    ca->string.value = NULL;
    ca->is_set = 0;
}

static void free_config_strings(struct confopt * const co_array, size_t array_length)
{
    for (size_t i = 0; i < array_length; ++i)
    {
        if (co_array[i].opt->type == CMDTYPE_STRING)
        {
            free_cmdarg_string(co_array[i].opt);
        }
    }
}

int ndpid_embed_run(const char * const pcap_file, int const out_fd)
{
    int retval = 1;

    if (pthread_mutex_trylock(&ndpid_embed_mutex) != 0)
    {
        close(out_fd);
        return 1;
    }

    init_logging("pcap-editor-nDPId");
    log_app_info();

    ndpi_set_memory_alloction_functions(
        ndpi_malloc_wrapper, ndpi_free_wrapper, ndpi_calloc_wrapper, ndpi_realloc_wrapper, NULL, NULL, NULL, NULL);

    set_config_defaults(&general_config_map[0], nDPIsrvd_ARRAY_LENGTH(general_config_map));
    set_config_defaults(&tuning_config_map[0], nDPIsrvd_ARRAY_LENGTH(tuning_config_map));

    set_cmdarg_string(&nDPId_options.pcap_file_or_interface, pcap_file);
    set_cmdarg_boolean(&nDPId_options.decode_tunnel, 1);
    set_cmdarg_boolean(&nDPId_options.enable_data_analysis, 1);
    set_cmdarg_ull(&nDPId_options.max_packets_per_flow_to_send, 5);
    /* A single reader thread, otherwise the same file would be processed (and reported) multiple times. */
    set_cmdarg_ull(&nDPId_options.reader_thread_count, 1);

    if (validate_options() != 0)
    {
        goto out;
    }

    global_context = ndpi_global_init();
    if (global_context == NULL)
    {
        goto out;
    }

    if (setup_reader_threads() != 0)
    {
        goto out_global;
    }

    /* Replace the collector socket with our fd; nDPId only uses write(2) on it. */
    reader_threads[0].collector_sockfd = out_fd;
    reader_threads[0].collector_sock_last_errno = 0;
    if (set_collector_block(&reader_threads[0]) != 0)
    {
        goto out_threads;
    }

    jsonize_daemon(&reader_threads[0], DAEMON_EVENT_INIT);
    run_capture_loop(&reader_threads[0]);
    process_remaining_flows();
    retval = 0;

out_threads:
    free_reader_threads();
out_global:
    ndpi_global_deinit(global_context);
    global_context = NULL;
out:
    free_config_strings(&general_config_map[0], nDPIsrvd_ARRAY_LENGTH(general_config_map));
    free_config_strings(&tuning_config_map[0], nDPIsrvd_ARRAY_LENGTH(tuning_config_map));
    free_cmdarg_string(&nDPId_options.pcap_file_or_interface);
    close(out_fd);
    pthread_mutex_unlock(&ndpid_embed_mutex);
    return retval;
}
