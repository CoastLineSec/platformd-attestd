/* SPDX-License-Identifier: LGPL-2.1-or-later */

#undef NDEBUG
#include <assert.h>
#include <unistd.h>

#include <systemd/sd-varlink.h>

static sd_varlink_reply_t on_reply;

static int check_reply(sd_varlink *link, sd_json_variant *parameters, const char *error_id,
                       sd_varlink_reply_flags_t flags, void *userdata) {
        if (!error_id)
                assert(sd_json_variant_is_sensitive(parameters) > 0);

        return on_reply(link, parameters, error_id, flags, userdata);
}

int __real_sd_varlink_bind_reply(sd_varlink *link, sd_varlink_reply_t callback);

int __wrap_sd_varlink_bind_reply(sd_varlink *link, sd_varlink_reply_t callback) {
        on_reply = callback;
        return __real_sd_varlink_bind_reply(link, check_reply);
}

int __real_sd_varlink_get_peer_uid(sd_varlink *link, uid_t *ret);

int __wrap_sd_varlink_get_peer_uid(sd_varlink *link, uid_t *ret) {
        int r;

        r = __real_sd_varlink_get_peer_uid(link, ret);
        if (r >= 0 && *ret == geteuid())
                *ret = 0;
        return r;
}
