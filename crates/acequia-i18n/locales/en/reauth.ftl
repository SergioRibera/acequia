reauth-title = Signing in again
reauth-access-expired = This device's access expired
reauth-access-expires-in = { $days ->
    [0] This device's access expires today
    [one] This device's access expires in 1 day
   *[other] This device's access expires in { $days } days
}
reauth-sign-in-to-return = Sign in again and it returns with its name, address and permissions.
reauth-admin-has-to-renew = Ask an administrator to renew it. The device is still registered.
reauth-sign-in-to-keep = Sign in again before then so you are not left out.
reauth-ask-admin-before = Ask an administrator to renew it before then.
reauth-sign-in = Sign in
reauth-sign-in-again = Sign in again
reauth-nothing-due = All up to date
reauth-nothing-due-body = Your organization isn't asking you to sign in again for now.
reauth-signed-in = Done, this device is still yours
reauth-no-providers = This network has no sign-in providers. An administrator renews devices.
reauth-same-account = Use the same account this device is registered with.
reauth-what-it-does = Every so often, the person of each device signs in again. A device whose person doesn't loses access until they do; it keeps its name, address and groups.
reauth-every-days = Every how many days
reauth-every-days-hint = From 2 to 730. With 0 nobody has to sign in again.
reauth-warn-days = Days of warning
reauth-warn-days-hint = From 1 to 30, and less than the period. No device loses access before they pass.
reauth-no-providers-title = No sign-in providers
reauth-no-providers-body = Nobody can renew their device by signing in; an administrator does.
reauth-without-provider = People without a provider
reauth-admin-renews = They expire too
reauth-admin-renews-hint = Guests and people added by hand have nowhere to sign in. Off, their devices never expire; on, an administrator renews them.
reauth-never-expire = Groups that never expire
reauth-never-expire-hint = For servers with nobody in front of them. { $count ->
    [0] No device is exempt by name.
    [one] 1 more device is exempt by name.
   *[other] { $count } more devices are exempt by name.
} At least one device of an owner always keeps access.
reauth-devices-due = Expired or about to
reauth-expired = Expired
reauth-in-days = { $days ->
    [0] Today
    [one] In 1 day
   *[other] In { $days } days
}
reauth-device-of = { $device }, { $owner }'s
reauth-renew-hint = Tap a device to renew it without its person signing in.
reauth-renewed = { $device } renewed
reauth-only-owners = Only an owner changes how often devices expire.
reauth-requested = Request sent: { $approver } approves it
reauth-more-exempt = { $count ->
    [one] One more group never expires and is not in this list.
   *[other] { $count } more groups never expire and are not in this list.
}
reauth-internet-blocked = Internet is blocked
reauth-internet-blocked-body = Your exit node doesn't serve this device now, and nothing leaves without it. To open the sign-in page, stop using it; you can choose it again afterwards.
reauth-stop-using-exit-node = Stop using it
