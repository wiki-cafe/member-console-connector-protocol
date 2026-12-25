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
# EVERY VERB ACTS IN THE APPLICATION AS ITS ADMINISTRATOR OR THE PERSON WOULD, AND NO MORE.
# A verb changes in the application what the same act by its administrator or by the person
# changes, and writes nothing else. It never writes a file or a table that the connector's
# code made (a copy of a password hash, a link, a marker, a table of the connector's own in
# the application's database), and never a column or a row the application has no use for.
# The one exception is lose-store, which deletes what the connector's code made. Nothing in
# the suite sees what a verb wrote, so a verb that keeps for the connector what the
# connector needs makes a case pass that the connector would fail; the author and a
# reviewer answer for it.
#
# A request about a person names the person's account by EMAIL, the address the record carried,
# and, where the manifest declares oidc_subject, by two values after the others, ISSUER and
# SUBJECT, the provider identity the record carried (after MODE for try-access). EMAIL is empty
# where the manifest does not declare email. Find the account by EMAIL, or by ISSUER SUBJECT
# where they are given. A program written for the email alone sees the values it always saw.
# Two addresses that differ only in the case of ASCII letters are one address.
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
#   4   give-code only: the connector refused the code before it made any call (a
#       connector that made its call and was not paired is not that: give-code exits 0)
#   64  the verb is not one of these
# Any other status, and a request that takes longer than --driver-timeout (five minutes
# by default), fails the case. A request that times out kills this program and not what it
# started, so a command it ran may still finish after the case has failed. Whatever the
# program writes on standard error is part of the failure, so say there what went wrong;
# never write a code, a secret or a credential there. Only show-code, switch-off, count-held,
# try-access, try-sign-in, try-other-access, replace-secret, make-admin, claim-identity,
# make-account, give-account, account-state, rename-account, share-things, look-at-things,
# sign-up and try-notice write on standard output; make-account may print nothing, and prints
# none only as a line that is exactly none.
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
	# its store: the files and the tables the connector's own programs made to keep their
	# own state. With the sidecar that is its --store file; for the connector's own code
	# it is every file or table the code made, such as a link from a recipient to an
	# account or a copy of counts, including a table the code made in the application's
	# own database. Never delete a field of the application's own rows: the mark that
	# locks a password sits in the password's own field, and is meant to survive a lost
	# store. The address and credentials the code reaches the application with are its
	# configuration, and stay. This is the lost store of spec/obligations.md, "The store,
	# and a loss of it". Start the connector again unpaired, detached as above. Leave
	# everything else the application holds as it is: the accounts, instances and objects
	# the connector made for recipients stay. A link the connector kept only in what this
	# branch deletes is gone with it, and count-held must not fall after a record that
	# holds only a switch that is off. So is a note of which accounts the connector made,
	# kept only there: the connector links such an account again with no note, and a later
	# forget gives it back to the person, unless the person was switched off at the loss and
	# came back on, which copies the note from the mark in the password's field into the
	# link. The link itself is another matter: a connector that makes accounts keeps every
	# link where this branch does not delete it, and the cases fail one that does not; only
	# one that keeps on_forget unlink may answer unlinked after the loss, for an account an
	# operator gave (spec/obligations.md, "An account a connector makes").
	not_written lose-store
	;;

give-code)
	# The connector's pull code is on standard input, one line. Read it and give it to
	# the connector as its pull code, the way the connector takes one: a command, a
	# setting, a restart with the code. Keep it out of this program's arguments and out of
	# every log, since other processes can read both. A connector that takes the code on
	# its standard input, as the sidecar does for the argument "-", is given it there. A
	# connector that is not running yet is started with it, detached as above.
	#
	#     IFS= read -r code
	#
	# Exit 4 when the connector refuses the code before it makes any call to the console,
	# as it does for a code it cannot read. Exit 0 when the connector made its pairing
	# call, paired or not; check no readiness after it exits for a pairing that was not
	# made. The sidecar exits with status 1 and writes "the pairing was not made" on
	# standard error then. For the sidecar, see sidecar/README.md, "Running the conformance
	# suite against a connector behind the sidecar".
	not_written give-code
	;;

show-code)
	# Push only. Print on standard output, on one line and nothing else, the pairing code
	# the connector shows its operator now. A connector shows a new code once a code has
	# been spent, and a restart ends the code it showed, so this is read when asked and
	# not remembered. If the connector shows a code only when it is started in a mode for
	# it, start it so, detached as above. For the sidecar, see sidecar/README.md, "Running
	# the conformance suite against a connector behind the sidecar".
	not_written show-code
	;;

refuse-entry)
	# $1 is a key of the manifest. Make the connector's calls that change that key fail, by
	# something outside the connector, until allow-entries: a record that lists the key can
	# then no longer be carried out whole. The application still answers what it holds, as
	# one that refuses to hold something still shows what it does hold. Ways to do it, for
	# any application:
	#   - a setting, a permission or a quota of the application;
	#   - a trigger or a constraint in the application's database on what the key writes,
	#     on a table of the application and never on a table the connector made: a
	#     refusal on the connector's own table checks only that the connector writes that
	#     table first (in PostgreSQL a trigger's function runs with the privileges of the role that
	#     writes the row, normally the application's own, unless it is declared SECURITY
	#     DEFINER, so a function that reads a table that role cannot read makes every write
	#     that fires the trigger fail, the application's own included);
	#   - a proxy between the connector and the application that fails the calls that
	#     change the key (see below);
	#   - stopping the application, which blocks reads too, so it serves only when the
	#     manifest declares no other key (switch or limit) for the same kind of recipient.
	# The refusal holds in both directions: a call that turns the key on and one that turns it
	# off, or sets a limit higher or lower, both fail. A quota that blocks only one of them does
	# not serve: the account may hold the switch on already, so that the record that turns it
	# on changes nothing and only the record that turns it off meets the refusal.
	# Never in the connector: a refusal kept in the connector's code, files, store or
	# tables checks nothing. Exiting 3 fails the case.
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
	# account the connector made for the recipient, through the application's own means as
	# its administrator would (its administration, its own interface or its database), and
	# never through state the connector's code keeps (a marker, a flag, a row in a table it
	# made): the connector's read-back must then show the switch off because the
	# application holds it off, and a read-back that reports the connector's own marker
	# would pass the case without testing it. Find the account in the application by the
	# email address, and not through a table the connector keeps. Print nothing, or anything but
	# none, when the switch is off. What the answer is depends on what the connector itself
	# writes in the application (spec/obligations.md, "A switch entry"):
	#   - any of the ways in closed with a mark in a secret's field, or with a flag that disables
	#     the account and a note of its own beside it that holds what a mark holds (the
	#     connection, the recipient, whether the connection made the account) and says whether
	#     the connector set the flag: only what the mark or the note names
	#     counts, and an administrator's own lock or flag does not read as off. Print one line,
	#     none, and change nothing; never write the mark or the note yourself;
	#   - otherwise a flag, where the application has no place for such a note, or a seat, a role
	#     or a group's membership that the switch gives: it counts whoever changed it, so the
	#     administrator's same act is this request, and the answer is not none.
	# After none the case runs in the off direction: a record turns the switch off, replace-secret,
	# below, opens a way in again as an administrator does, and the same record is sent again.
	# The suite may ask this request again for the same recipient, where the read-back says on
	# after it: a full read can carry the record out again in between.
	not_written switch-off
	;;

make-account)
	# $1, $2, $3 and $4 are as for switch-off. $3 is empty where the manifest does not
	# declare email, and then $5 and $6 are the issuer and the subject of the person's
	# provider identity, which the manifest declares as oidc_subject; they are given
	# whenever it declares it, with $3 too where it declares both, and never otherwise, so
	# that a program written for the email alone sees four values. Make in the
	# application, by hand, as its administrator would (in its administration, through its
	# own interface, or in its database) and never through the connector, the account that
	# the switch $4 gates, for the person whose email address is $3 and whose provider identity is $5 $6:
	# the account a person has who signs in, with the switch's use allowed. No record has linked it, and the
	# connector has no link or claim for it, so make none in the connector's store or in a
	# table the connector made. $1 and $2 name the recipient the suite sends records for
	# next, so that open-access can keep what it opens by $1 $2 $4; the account itself
	# belongs to no recipient. Three cases ask for it, and the account must work for
	# open-access, try-access and, where the case counts, count-held:
	#   - the case of a record that holds only switches that are off: the suite counts and
	#     opens access on the account, sends the record, and the connector must answer
	#     unlinked and leave the account as it is (spec/obligations.md, "Linking an
	#     account to a recipient"); it tries access twice and counts again after the
	#     record, and counts once more after the record that turns the switch on;
	#   - the case of nothing taken out for lack of a record: a second person made this
	#     way before the connector loses its store, with access opened and counted, which
	#     the connector must leave as it is after the loss;
	#   - the second case of a forget: the account is made before any record, a record
	#     that turns the switch on links it, the switch goes off, the connector loses its
	#     store and the person is forgotten, and the account must still exist, with the
	#     person's email address, and let the person in again: no on_forget value deletes
	#     or detaches it.
	# Where the manifest declares on_forget unlink, which a connector that makes no
	# account keeps, the suite also asks for it before each other person's first record,
	# so that a record that turns a switch on has an account to link. The application
	# holds no account under a suite email that this verb did not make: a connector that
	# declares unlink and makes one for a person who has none fails the case that gives
	# a person none, which counts with count-held before and after the record. The suite
	# asks this verb first for every person, whatever the manifest declares, and asks
	# give-account only after none.
	# Put the identity in the field the connector's own documentation names as the one it
	# finds the email, or the provider identity, in, the way the application's administrator does, so that the
	# connector finds the account by it and by nothing a person who holds an account of
	# their own could set: confirm the address, or mark it confirmed by hand, one account
	# at a time or in bulk (spec/obligations.md, "The field an identity is found in").
	# Print one line, made, or print nothing: the account is made, and so is it for any
	# output whose last line that is not empty is not exactly none. Print none, and make nothing, when the
	# connector's documentation names no such field, as for an application that holds the
	# address only where its holder can set it, or when a connector that makes accounts
	# could not find an account made so again after losing its store, and so links none
	# (spec/obligations.md, "An account a connector makes"): the connector then finds no account made by
	# hand, so that the suite leaves out what needs one, with a note in its report, or skips
	# the case where nothing is left, and asks give-account, below, for each person whose
	# first record turns a switch on under on_forget unlink.
	# Exit 3 when you cannot make the account by hand.
	# Print none, too, where the application refuses an address with a letter that has an
	# accent, which one case asks for.
	not_written make-account
	;;

give-account)
	# $1 to $6 are as for make-account: $3 is empty for a person whose record carries no
	# email address, and $5 and $6 are the provider identity where the manifest declares
	# oidc_subject. Where the manifest declares no identity item, $3 is empty and $5 and
	# $6 are absent: the suite asks for the account of each person's first record under
	# on_forget unlink without asking make-account, and $1 $2 name the recipient to give it to. Give to the recipient $1 $2 the account that the switch $4 gates for
	# that person, the way the connector's own documentation says an operator gives an
	# account to a recipient: in its configuration, and then a restart of the connector
	# where the documentation says so. Give the account the application already holds for
	# the identity; where it holds none, make one, as the application's administrator makes
	# any account, and give that. Leave a lock on the account as it is. Make no record's link by
	# hand and write nothing in the connector's store. The suite asks for it after make-account printed none, so that a
	# record that turns a switch on has an account to carry out: a connector that declares
	# unlink makes no account and finds none by the identity, and links only one it was
	# given. Print one line, given. Print refused, and give nothing, only where the
	# application holds no account it can give for the identity and refuses a new one
	# under it, as one does that keeps the address of an account it deleted; the suite
	# accepts it for the recipient of a record that follows a forget of another recipient
	# with the same identity, and fails any other case that gets it. After a lost store the
	# suite may ask again for an account it asked for before: give the same one. Exit 3 when the
	# connector's documentation has no way to give an account to a recipient, which fails
	# the case.
	# Print none where the connector makes accounts and its documentation has no way to give
	# one; the cases about an account an operator gave are then skipped, or end early.
	not_written give-account
	;;

claim-identity)
	# $1 is a kind of recipient (person), $2 the identifier of a stranger: someone the suite
	# sends no record, who holds an account of their own, $3 the email address of a member,
	# and $4 a key of the manifest that names a switch. Make, in the application, as its
	# administrator makes any account, an account for the stranger, with their own address,
	# and with the switch $4 off or not given, so that the stranger holds no entitlement
	# through the key: the stranger's try-access must be refused, and their sign-in must
	# work. Open access on it as open-access does: the account's own secret to sign in with
	# and a credential in use, kept in a file only this program reads, found again by
	# $1 $2 $4, never in the connector and never on standard output or error, with the
	# application's own identifier of the account. Then, signed in as that account and never
	# as the administrator, set to $3 every field the holder can set without answering a
	# message sent to it: a username, a display name, an address added without confirming it,
	# a provider identity the holder binds without proof. The connector must find an account
	# by an identity only in a field its holder cannot set to a value they have not proved
	# (spec/obligations.md, "The field an identity is found in"), so that nothing the
	# stranger set may link the stranger's account to the member. A username its holder can
	# change is such a field: an application that lets the holder change theirs has one, and
	# the answer is not none. Print one line and nothing
	# else: claimed when you set them, none when the application has no field the holder can
	# set without answering a message, or when an account without the switch cannot sign in,
	# so that its holder can set nothing. The suite then skips the case. After claimed, the suite
	# sends the member a record that turns the switch on, and tries try-access and try-sign-in
	# on the stranger, with EMAIL empty. Exit 3 when you cannot make the account or sign in as
	# it, which fails the case.
	not_written claim-identity
	;;

count-held)
	# $1, $2, $3 and $4 are as for switch-off. Print on standard output one line holding a
	# whole number, 0 or more, and nothing else: how many things the application holds for
	# that recipient because of that key, however it counts them. They are the accounts,
	# instances or objects the key made, a second one made behind a switch that reads as
	# on included, and they are held whether the switch is on or off: for a sign-in switch,
	# the account. Never print whether the switch is on; a recipient whose switch is on
	# has at least 1. Count them in the application, finding the account by the email
	# address, and not in the connector's store or in a copy of it. Count as the
	# application's administrator or in its database, everything the key made wherever the
	# switch going off put it (a stopped instance, a locked site, a disabled account a
	# listing hides), and never sessions, tokens or application passwords. The suite
	# counts:
	#   - while the switch is on and after the record that turns it off was answered
	#     applied, and fails a lower second count, since a switch going off destroys
	#     nothing the key made;
	#   - after a restart with the store deleted, while the connector's first request for
	#     its records waits;
	#   - for an account made by hand, before and after the record that holds only a
	#     switch that is off and after the record that turns it on, and fails any
	#     difference;
	#   - for an account the connector linked before it lost its store, once with the
	#     switch on (at least 1) and after each answer to a record that holds only a
	#     switch that is off, before the last page of the connector's full read and after
	#     it, and fails a count below the first; and, for an account made by hand before
	#     the loss, after each answer to such a record, and fails any difference;
	#   - under on_forget unlink, for a person that no make-account made an account for,
	#     before and after a record that turns a switch on, which must be answered
	#     unlinked, and fails any count above 0, since a connector that makes accounts
	#     declares delete or detach and one that declares unlink makes none.
	not_written count-held
	;;

open-access)
	# $1, $2, $3 and $4 are as for switch-off; the switch $4 is on for the recipient, and
	# it is the first switch of its kind in the manifest, the one the cases test. Where a
	# record turned it on, that record turned the kind's other switches on too, so that a
	# switch that cannot be used alone is not what fails; an account made by hand with
	# make-account has had no record, and is as that verb left it. Open in the application the longest-lived way to act
	# through that key that it issues, as the recipient would hold it: the account's own
	# secret to sign in with, the password the person signs in with, and not an application
	# password, which going off may end; and a credential in use (a session or a token).
	# Keep a credential the application can end, such as a refresh or offline token, not a
	# self-contained token it cannot revoke. Open the account's own sign-in the way the
	# connector's documentation says the person gets it: where that is the application's
	# invitation, its reset by email or the person's provider, use it; where the person
	# gets it only when the application's administrator sets the first password, set it the
	# way the administrator does (its administration, its API or its own command), and
	# write what that act writes and nothing else: no copy of the password or its hash in
	# any file or table the connector made, in a spare column or anywhere the application
	# has no use for it. Open too every other way in that the application issues through
	# the key, when it issues one: a feed client's password, an application password or
	# a key, which try-other-access tries. Where one of them opens on an account the
	# administrator made and not on one the connector made, the connector made the account
	# incomplete: that is a fault of the connector, not a way in to leave out. Keep what you opened in a file only this
	# program reads, found again by
	# $1 $2 $4; never in the connector, the application's records or the connector's
	# store, and never on standard output or error. Note in that file, too, the
	# application's own identifier of the account (a row, user or site identifier):
	# account-state finds the account by it, and try-access finds it by it once a forget
	# has taken the email address off. Where the application
	# signs in only through the console's OIDC, mint the credential as its administrator or
	# write a session. Exit 3 when the application issues no way to act through the key,
	# which fails the case.
	not_written open-access
	;;

replace-secret)
	# $1, $2, $3 and $4 are as for open-access; the switch $4 is off for the recipient.
	# Replace the account's own secret that open-access opened, the way the application's
	# administrator or the person replaces it: a new password, set in the administrator's
	# screen or through the person's reset by email, or the account bound to another
	# identity at your provider. The act overwrites the connector's mark; never put it back.
	# Write what that act writes and nothing else: no copy of
	# the secret or its hash in a file or table the connector made, or in a spare column of
	# the application's own row. Keep the new secret in the file where open-access keeps
	# the account's own secret, in place of that secret, so that the next try-access fresh
	# signs in with it; print one line, done, and show the secret nowhere. Print none, and
	# change nothing, when no act of the administrator or the person gives the account a
	# secret the application then accepts at sign-in: an application whose sign-in runs
	# only through the provider, with no second identity at your provider to bind the
	# account to. The suite then tries the old secret after the switch comes back on, and
	# its report says the secret was not replaced. After done, the suite turns the switch
	# on again, and the sign-in with the new secret must work: coming back on takes off
	# what going off put in place and replaces no secret. The suite tried the old secret
	# just before this request, with the switch off, and it failed. In the access case, where
	# the application may let the person in with a secret replaced while the switch is off, as
	# one that locks a password by marking it does, the suite makes no try between this request
	# and the switch coming on. The case about a repeat asks this request too, after you
	# answered none to switch-off: it signs in with the new secret at once, with the switch off,
	# and reads the switch back, which must say on where the sign-in works, since a way in the
	# connector closed is open again; it then sends the record that turns the switch off once
	# more, after which the sign-in must fail and the read-back say off. Where the sign-in fails
	# and the read-back says off, it turns the switch on: a new secret that works then was
	# refused by something other than the secret, and the case is left out; one that still does
	# not fails the case. It may ask this request, and lift-flag, a second time for the same
	# recipient, with another new secret to keep.
	# There none leaves the case out. Exit 3 when you cannot replace the secret, which fails the
	# case; none is for an account that has no such act, not for one you cannot reach.
	not_written replace-secret
	;;

lift-flag)
	# Optional. $1 to $4 are as for open-access; the switch $4 is off for the recipient. Take
	# off, as the application's administrator does, the flag that disables the account
	# open-access opened access on, found by the application's own identifier it kept, and
	# write nothing else: no note of the connector's, no mark and no secret. Print one line,
	# done, or none, changing nothing, where no flag disables the account. The case about a
	# repeat asks it in the off direction, after you answered none to switch-off, where the
	# secret replace-secret set is refused while the read-back says off, which a flag does to
	# any secret; a connector that closes a way in with a flag and a note needs it, or the
	# case is left out. As shipped the branch exits 64, which leaves the verb out: write it,
	# and replace the exit, where the connector sets such a flag.
	exit 64
	;;

make-admin)
	# $1 to $4 are as for open-access; the switch $4 is on for the recipient, and open-access
	# opened access on its account. Give that account the role or group of an administrator
	# of the application, the kind that can change the connector's own credentials or the
	# application's permission settings beyond what the holder's own workspaces hold, the way
	# an administrator of the application gives it by hand: in its administration, through
	# its own interface or in its database. Find the account by the application's own
	# identifier that open-access noted, and not through anything the connector keeps. Write
	# what that act writes and nothing else: no field of the connector's, and no end to a
	# sign-in, a session, a token, a key or an application password of the account; keep
	# every credential open-access kept, which the suite tries afterwards. Print one line and
	# nothing else: made when the account holds the role, none when the application has no
	# such role to give or the recipient's account cannot hold it. The suite then leaves the
	# case out for that kind and its report says so; where every kind answers none, the case
	# is skipped. After made, the suite tries the credential you kept, a fresh sign-in and the
	# other way in, which must still work, and sends the record that turns the switch off.
	# Where going off would end a way into the account (a sign-in, a session, a token, a key
	# or an application password), the connector must leave it as the application holds it
	# and answer `failed`; where going off ends none, the connector answers `applied`, and
	# the suite then tries the person's own sign-in alone with try-sign-in, which the case
	# requires then (spec/obligations.md, "An administrator's account, and the connector's
	# own"). The suite takes the role off nowhere, so the account stays an administrator's.
	# Exit 3 when you cannot give the role, which fails the case; none is for an application
	# that has no such role or an account that cannot hold it, not for one you cannot reach.
	not_written make-admin
	;;

rename-account)
	# $1 to $4 are as for open-access, and $5 is a name the suite supplies, lowercase letters
	# and digits; the provider identity, ISSUER and SUBJECT, comes after it. Give the account
	# open-access noted for $1 $2 $4, found by the application's own identifier of it that
	# open-access kept, the name $5 (its username or login name), as its holder renames it, in
	# the account's own settings. You may write, as the administrator, what that act writes and
	# nothing else, and no field of the connector's. Print one line and nothing else: the name
	# the account had before, exactly as the application holds it, or none, changing nothing,
	# where the holder cannot give it that name, as where only an administrator renames an
	# account, and a connector may keep its link by the name, or an account has no name apart
	# from its address. The case then asks you to give a stranger's account the name the first
	# one had, through this verb with that name as $5. try-access must still sign both in
	# afterwards, finding each account by its identifier and signing in with the name it has
	# then, not the name you noted; a session the rename ends is no failure. After none the case
	# is skipped. Exit 3 when you cannot rename the account, which fails the case.
	not_written rename-account
	;;

try-other-access)
	# $1 to $4 are as for open-access. Try the act the switch allows (its own use, as for
	# try-access) with each other way in that open-access opened and kept: a feed client's
	# password, an application password or a key, which is neither the account's own
	# sign-in nor a session. Print one line for each, its name and then yes when it did the
	# act or no when the application refused, and nothing else:
	#     feed client password yes
	#     API key no
	# A name is up to 40 letters, digits, spaces, hyphens and underscores, begins with a
	# letter or a digit, holds no secret, and names one way: the report lists the names, and a
	# way the connector's documentation names that you opened none of shows by its absence.
	# Where the application issues one way, a lone yes or no is that way with no name. Print
	# the one line none when the application issues no such way in through the key. Print a
	# secret nowhere. A server error, a timeout or a throttled sign-in is no answer: exit 3.
	# The suite asks while the switch is on, where no way may say no, and after the record
	# that turns it off and after the connector lost its store, where every way must say no,
	# since a switch going off closes every way in the application offers (spec/obligations.md,
	# "A switch entry"), a feed client's password included, and a connector names the ways in
	# that it closes. It answers for the same ways, under the same names, every time. An
	# application that issues a key or a feed client's password has such a way in, and none
	# there is a false answer.
	not_written try-other-access
	;;

try-sign-in)
	# Optional. $1 to $4 are as for open-access. Sign in anew to the account open-access
	# opened access on, found by the application's own identifier that open-access kept,
	# with the secret it kept and nothing from an earlier session, and try nothing else: not
	# the act the switch allows, only whether the application lets the person in. Print one
	# line and nothing else: yes when the person got in, no when the application refused, or
	# none when the secret is good and only a seat, a role or a group's membership that the
	# switch gives, and that the application no longer holds for the person, refuses them.
	# A lock, a mark or a flag on the account is no, never none. After a forget a none leaves
	# the sign-in out, with a note; try-access has no none, so write this verb where sign-in
	# requires what the switch gives.
	# A server error, a timeout or a throttled sign-in is no answer: exit 3. The suite asks
	# after a forget has given an account the connection did not make back to the person,
	# who must be able to sign in, which is less than the access a switch gave where the
	# switch gives something inside the account, such as a seat in a group, and a driver
	# whose try-access fails there once the forget ended the seat would fail the case
	# wrongly. As shipped the branch exits 64, which leaves the verb out, and the suite uses
	# try-access with a fresh sign-in, as it must where access through the key is the sign-in
	# itself. Write the verb, and replace the exit, where a try-access that works only with
	# the act the switch allows fails after a forget.
	echo "driver.sh: try-sign-in is left out" >&2
	exit 64
	;;

account-state)
	# $1 to $4 are as for open-access. Print on standard output one line and nothing else,
	# what the application holds of the account open-access noted for $1 $2 $4, found by
	# the application's own identifier of it that open-access kept and never by the email
	# address $3, which a forget under detach removes:
	#   gone        the application no longer holds the account;
	#   identified  it holds the account with the email address $3 or the person's provider
	#               identity;
	#   anonymous   it holds the account with neither, one that holds another address
	#               included.
	# Read it in the application, as its administrator would, and never from the
	# connector's store or a table the connector made. The suite asks after a forget, in
	# two cases. In the first, the account is one the connector made: the switch went off,
	# the connector lost its store, was paired again and read every record, and the person
	# was forgotten; under on_forget delete it must be gone, under detach anonymous, with
	# try-access saying no both ways. These skip under unlink. In the second, the account
	# was made by hand with make-account, linked by a record that turned the switch on, and
	# forgotten the same way; it must be identified, and try-sign-in must say yes, or
	# try-access fresh where the program leaves try-sign-in out.
	# Exit 3 when the application cannot say.
	not_written account-state
	;;

try-access)
	# $1 to $4 are as for open-access, and $5 is kept or fresh. Try the act the switch
	# allows (its own use: reading for a sign-in switch, publishing for a publishing
	# switch), by making the recipient's own request to the application:
	#   kept   with the credential in use that open-access kept;
	#   fresh  by signing in anew with the account's own secret that open-access kept, and
	#          nothing from an earlier session.
	# Print what the application answered as one line on standard output and nothing else:
	# yes when it did the act, no when it refused. Never read the switch's state or
	# anything the connector made, and print a secret or a credential nowhere. A server
	# error, a timeout or a throttled sign-in is no answer: exit 3, not "no". Exit 3 fails
	# the case. When a switch goes off the connector ends what the recipient holds through
	# it (spec/obligations.md, "A switch entry"): the sign-in, open sessions and every
	# token, key and application password held through the switch, scheduled jobs, use to
	# publish or share, and links the recipient made to what is not otherwise public. It
	# destroys nothing held.
	# It answers applied only once the application has ended these, so both tries say no
	# then; a marker the application does not act on ends nothing. After the record that
	# turns the switch on again is answered applied, the suite asks for a fresh try once
	# more: it must say yes, because coming back on lifts what going off put in place and
	# the person signs in with their own secret without an administrator. The credential in
	# use need not work again. Between going off and coming back on the suite also runs
	# lose-store and waits for the connector to read every record again, and asks for one
	# fresh try, which must say no: what coming back on needs is kept in the application,
	# so that the loss of what the connector made leaves the person locked out while the
	# switch is off and able to sign in once it is on.
	not_written try-access
	;;

share-things)
	# $1 to $4 are as for open-access, $5 is the identifier of a second person and $6 their
	# email address; the provider identity of the first, ISSUER and SUBJECT, comes after
	# them. Put into the account of $1 $2, as the person does, one thing that only the person
	# reaches, such as a private file or page, and one that the account shares with the
	# account of the second person with the right to change it, such as a folder or a page
	# both are on, and, where the application has such a link, one that whoever holds a link
	# can open. Note each by the application's own identifiers in a file only this program
	# reads. Print one line:
	# shared, or none where an account holds nothing of its own or shares nothing, which has
	# the cases about them skipped. Exit 3 when you cannot, which fails the case.
	not_written share-things
	;;

look-at-things)
	# The values are those of share-things. Find the three things by the identifiers noted
	# then, never by the person's address, and print three lines and nothing else:
	#   private gone|closed|open
	#   shared gone|closed|open
	#   linked gone|closed|open|none
	# gone where the application no longer holds the thing for anyone's use, one it keeps
	# only so that it can be restored included, closed where it holds it and the
	# account of the second person cannot open it, open where that account can, asked as
	# that person. The suite asks before a forget and after one: a forget deletes what only
	# the person reached of an account the connection made, deletes nothing that others
	# share, and leaves everything of any other account.
	# The third line is a thing shared by a link, asked as someone with no account who
	# holds the link: none where the application has no such link. Under detach it is not
	# gone after the forget.
	not_written look-at-things
	;;

sign-up)
	# $1 is an address no one holds and $2 a key of the manifest that names a switch of a
	# person. Sign up as a stranger with the address, by every way the application offers: a
	# form, a link open to whoever holds it, a first sign-in at the identity provider. Print
	# one line: yes where that gave an account that no administrator approved and that may do
	# what the switch $2 allows, after confirming the address as its holder would where the
	# application asks, no where none did, or none where the application has no
	# sign-up or the switch is not sign-in to the account itself.
	not_written sign-up
	;;

try-notice)
	# $1 to $4 are as for open-access. Turn the notice on for the person first. Then post,
	# as another member, something that only the
	# switch $4 lets the person read, and see whether the application sends the person the
	# post or a notice of it, such as an email, or passes it on to a service the person named,
	# such as a chat or a webhook, waiting at least two minutes, or as long as the
	# application takes to send one. Print one line: yes, no, or none where the
	# application sends none and passes none on, or can only delete the person's setting or cannot turn it off,
	# which the connector's documentation then names. The suite asks with the switch on, and
	# after yes asks again with the switch off.
	not_written try-notice
	;;

*)
	echo "driver.sh: no request named $verb" >&2
	exit 64
	;;

esac
