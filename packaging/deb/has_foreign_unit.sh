# A unit the operator wrote for a homeserver of their own. It wins over the
# packaged one, and its service is not ours to start, stop or restart.
has_foreign_unit() {
    [ -f "/etc/systemd/system/$UNIT" ] &&
        ! grep -q '^ExecStart=/usr/bin/pubky-homeserver --data-dir /var/lib/pubky-homeserver' "/etc/systemd/system/$UNIT"
}
