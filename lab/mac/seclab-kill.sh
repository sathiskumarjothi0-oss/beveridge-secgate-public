#!/bin/bash
# Emergency stop of the SecGate lab from a second machine (backup to the app's button):  bash seclab-kill.sh
# Cuts all lab networking, takes the lab bridge down and force-stops the lab VM on the lab host. Training is not touched.
ssh -o ConnectTimeout=8 lab-host sudo -n /usr/local/sbin/seclab-ctl kill && ssh lab-host sudo -n /usr/local/sbin/seclab-ctl status
