rules-choose-at-least-one-group-person = Choose at least one group, person or device.
rules-choose-at-least-one-destination = Choose at least one destination.
rules-group-no-longer-exists-remove-it = The group { $name } no longer exists. Remove it or choose another one.
rules-isn-t-port-they-go-from = { $value } isn't a port: they go from 1 to 65535.
rules-range-goes-from-low-to-high = The range goes from low to high, for example 8000-8100.
rules-choose-at-least-one-day = Choose at least one day.
rules-read-only = Read only
rules-with-auditor-role-you-can-view = With the Auditor role you can view, test access and read the history. Changing rules takes the Network admin role.
rules-ask-for-role = Ask for the role
rules-test-access = Test access
rules-requests = Requests ({ $requests })
rules-no-rules-yet = No rules yet
rules-everything-is-closed-no-device-reaches = Everything is closed: no device reaches another until a rule allows it.
rules-start-from-template = Start from a template
rules-create-rule-from-scratch = Create a rule from scratch
rules-search-rules-groups-or-people = Search rules, groups or people
rules-nothing-matches = Nothing matches { $read }
rules-try-group-person-or-device = Try a group, a person or a device.
rules-couldn-t-calculate-impact = Couldn't calculate the impact: { $e }
rules-blocks-always-win = Blocks, always win
rules-allows-order-doesn-t-matter = Allows, order doesn't matter
rules-rule-history = Rule history
rules-access-rules = Access rules
rules-new-rule = New rule
rules-everyone-to-their-own-devices = Everyone to their own devices
rules-whole-organization-can-reach-their-own = The whole organization can reach their own devices
rules-admins-to-whole-network = Admins to the whole network
rules-admins-can-reach-whole-organization = admins can reach the whole organization
rules-team-to-its-servers = A team to its servers
rules-you-choose-group-and-servers-ssh = You choose the group and the servers; SSH and HTTPS
rules-allow = Allow
rules-block = Block
rules-who = Who
rules-except = Except
rules-from = { $value } from { $value2 }
rules-device-requirements = Device requirements
rules-none = None
rules-3-of-don-t-meet-them = 3 of the { $value } don't meet them today
rules-can-reach = Can reach
rules-1-device = 1 device
rules-devices = { $reach_devices } devices
rules-ports = Ports
rules-if-you-leave-it-empty-all = If you leave it empty, all traffic
rules-when = When
rules-always = Always
rules-active-now-until = Active now, until { $value }:{ $value2 }
rules-description = Description
rules-so-other-admins-understand-what-it = So other admins understand what it's for
rules-check-marked-fields = Check the marked fields
rules-nothing-was-applied-your-draft-is = Nothing was applied; your draft is kept while you fix it.
rules-in-words = In words
rules-delete-rule = Delete rule
rules-test = Test
rules-review-changes = Review changes
rules-edit-rule = Edit rule
rules-delete-this-rule = Delete this rule?
rules-first-you-ll-see-who-loses = First you'll see who loses access; nothing is applied until you confirm.
rules-review-deletion = Review deletion
rules-except-2 = except { $value }
rules-only-with = only with { $value }
rules-you-re-only-person-with-role = You're the only person with the { $role } role: the change is applied when you confirm.
rules-update-request = Update request
rules-send-for-approval = Send for approval
rules-apply = Apply
rules-back = Back
rules-rule-applied-as-v = Rule applied as v{ $version }
rules-view = View
rules-request-updated-approver-reviews-it-again = Request updated; the approver reviews it again
rules-request-sent-to = Request sent to { $approver }
rules-rule-has-errors = The rule has errors
rules-no-connection-to-coordinator-nothing-was = No connection to the coordinator. Nothing was applied; your draft is kept.
rules-couldn-t-apply-rule = Couldn't apply the rule: { $e }
rules-new-rule-2 = New rule
rules-edited = Edited
rules-nothing-was-applied-yet-this-is = Nothing was applied yet. This is how the network looks if you confirm.
rules-1-device-loses-access-devices-lose = { $lose ->
        [one] 1 device loses access
       *[other] { $lose } devices lose access
    }
rules-their-connections-are-cut-as-soon = Their connections are cut as soon as it's applied. { $connected_losing } are connected now.
rules-see = See the { $lose }
rules-this-rule-wouldn-t-change-anything = This rule wouldn't change anything
rules-rule-already-allows-all-of-this = The rule { $covered_by } already allows all of this. You can save it anyway or edit the other one.
rules-block-already-covers-this = A block already covers this
rules-no-device-meets-these-requirements-today = No device meets these requirements today
rules-would-have-peers = { $device } would have { $peers } peers
rules-phone-gets-up-to-about = A phone gets up to about { $cap }.
rules-too-many-exceptions = Too many exceptions
rules-use-group-for-exceptions = Use a group for the exceptions.
rules-what-changes = What changes
rules-nobody = Nobody
rules-1-device-devices = { $n ->
        [one] 1 device
       *[other] { $n } devices
    }
rules-gain-access = Gain access
rules-lose-access = Lose access
rules-get-update = Get an update
rules-more-peers-on-one-device = More peers on one device
rules-wins-over = Wins over
rules-examples = Examples
rules-can-approve = Can approve: { $value }
rules-note-for-approver-optional = Note for the approver (optional)
rules-for-example-what-change-is-for = For example, what the change is for
rules-seen-by-approver-and-in-history = Seen by the approver and in the history
rules-cancel = Cancel
rules-send-request = Send request
rules-enable-needs-approval = Turn on { $rule }: { $gain ->
        [one] 1 device gains
       *[other] { $gain } devices gain
    } access. There are { $members } people with the { $role } role, so it's applied when { $others ->
        [one] the other one
       *[other] another one
    } approves it.
rules-change-needs-approval = There are { $members } people with the { $role } role. Your change is applied when { $others ->
        [one] the other one
       *[other] another one
    } approves it; until then the rule stays as it is.
rules-change-deleted = deleted
rules-change-turned-on = turned on
rules-change-turned-off = turned off
rules-change-edited = edited
rules-same = same
