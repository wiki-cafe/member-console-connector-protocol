#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# A driver for membcons-conformance --driver. The suite runs this program once for each
# thing it asks of the connector's author, as
#
#     driver.sh VERB [-- VALUE...]
#
# with no shell in between, so a value arrives as it is, spaces and all. The environment
# variable MEMBCONS_CASE names the case that asks. Copy this file and write each branch
# below for the application and the connector you are writing it for. A branch still
# marked "not written" says so on standard error and exits 3, which fails the cases that
# need it and says why; the cases that need no verb still run.
#
# EVERY REQUEST IS CARRIED OUT IN THE REAL APPLICATION. The cases check the connector
# through what the application holds and refuses, so a branch that answers from a
# variable, a file of its own, a stub or the connector's own store checks nothing. If a
# branch calls the connector to learn what the application holds, it learns what the
# connector remembers, which is what the cases are written to tell apart from what the
# application holds.
#
# Exit status:
#   0   done
#   3   this driver cannot do what was asked: the case fails and says so
#   4   give-code only: the connector refused the code before it made any call
#   64  the verb is not one of these
# Any other status, and a request that takes longer than --driver-timeout (five minutes
# by default), fails the case. A request that times out kills this program and not what it
# started, so a command it ran may still finish after the case has failed. Whatever the
# program writes on standard error is part of the failure, so say there what went wrong;
# never write a code there. Only show-code and count-held write on standard output.
#
# MEMBCONS_CASE is the identifier of the case that asks; for the first pull code, which
# the suite gives before any case runs, it is "pairing".
#
# restart and lose-store START THE CONNECTOR AND RETURN. Start it detached, with its
# standard input from /dev/null and its output in a file, for example
#
#     nohup ./my-connector --store "$STORE" >>"$LOG" 2>&1 </dev/null &
#
# A connector left holding this program's standard output or error is cut off from them
# two seconds after the program exits, and one that writes to them then can die of it.

set -eu

verb=${1-}
if [ $# -gt 0 ]; then
	shift
fi
if [ "${1-}" = "--" ]; then
	shift
fi

not_written() {
	echo "driver.sh: $1 is not written" >&2
	exit 3
}

case $verb in

restart)
	# Stop every process that belongs to the connector: its own code, and any program it
	# runs behind, such as the sidecar. Then start them again with the key, the pairing
	# and the store they had, detached as above. Return once they are started; the suite
	# watches what the connector does next. Leave the application as it is.
	not_written restart
	;;

lose-store)
	# Stop every process that belongs to the connector. Delete its key, its pairing and
	# its store: whatever the connector's own programs made to keep their own state,
	# wherever it lives. With the sidecar that is its --store file; for the connector's
	# own code it is every file or table the code made, such as a link from a recipient
	# to an account or a copy of counts, including a table the code made in the
	# application's own database. The address and credentials the code reaches the
	# application with are its configuration, and stay. This is the lost store of
	# spec/obligations.md, "The store, and a loss of it". Start the connector again
	# unpaired, detached as above. Leave everything else the application holds as it is:
	# the accounts, instances and objects the connector made for recipients stay.
	not_written lose-store
	;;

give-code)
	# The connector's pull code is on standard input, one line. Read it and give it to
	# the connector as its pull code, the way the connector takes one: a command, a
	# setting, a restart with the code. Keep it out of this program's arguments and out of
	# every log, since other processes can read both. A connector that is not running yet
	# is started with it, detached as above.
	#
	#     IFS= read -r code
	#
	# Exit 4 when the connector refuses the code before it makes any call to the console,
	# as it does for a code it cannot read.
	not_written give-code
	;;

show-code)
	# Push only. Print on standard output, on one line and nothing else, the pairing code
	# the connector shows its operator now. A connector shows a new code once a code has
	# been spent, and a restart ends the code it showed, so this is read when asked and
	# not remembered. If the connector shows a code only when it is started in a mode for
	# it, start it so, detached as above.
	not_written show-code
	;;

refuse-entry)
	# $1 is a key of the manifest. Make the connector's calls that change that key fail, by
	# something outside the connector, until allow-entries: a record that lists the key can
	# then no longer be carried out whole. The application still answers what it holds, as
	# one that refuses to hold something still shows what it does hold. Ways to do it, for
	# any application:
	#   - a setting, a permission or a quota of the application;
	#   - a trigger or a constraint in the application's database on what the key writes;
	#   - a proxy between the connector and the application that fails the calls that
	#     change the key (see below);
	#   - stopping the application, which blocks reads too, so it serves only when the
	#     manifest declares no other key (switch or limit) for the same kind of recipient.
	# Never in the connector: a refusal kept in the connector's code, files or store
	# checks nothing. Exiting 3 fails the case.
	# A proxy: the connector reaches it through its configured address, or through
	# HTTPS_PROXY, a hosts entry and a certificate authority added to the trust store its
	# runtime already reads. Do not edit the connector's code or dependencies, and do not
	# replace a certificate it pins. Fail only the requests that change this key, once the
	# account exists, and answer each with the status and body the application gives when
	# it refuses; do not drop the connection or answer 5xx, and let the requests that read
	# pass. A proxy cannot fail a call the connector never makes, and cannot split one key
	# out of a request that carries several; there, use a permission, a scoped credential
	# or a setting of the application.
	not_written refuse-entry
	;;

allow-entries)
	# End every refusal refuse-entry made, and return only once the application answers
	# again, so that the connector's calls for every key work.
	not_written allow-entries
	;;

switch-off)
	# $1 is a kind of recipient (person or workspace), $2 its identifier, $3 the email
	# address the record for it carried (empty when it carried none), and $4 a key of the
	# manifest that names a switch. Turn that switch off in the application, for the
	# account the connector made for the recipient, as a person with access to the
	# application would: in its administration, through its own interface, or in its
	# database. Find the account in the application by the email address, and not through a
	# table the connector keeps.
	not_written switch-off
	;;

count-held)
	# $1, $2, $3 and $4 are as for switch-off. Print on standard output one line holding a
	# whole number, 0 or more, and nothing else: how many things the application holds for
	# that recipient because of that key, however it counts them. They are the accounts,
	# instances or objects the connector made, a second one made behind a switch that
	# reads as on included. Count them in the application, finding the account by the
	# email address, and not in the connector's store or in a copy of it.
	not_written count-held
	;;

*)
	echo "driver.sh: no request named $verb" >&2
	exit 64
	;;

esac
