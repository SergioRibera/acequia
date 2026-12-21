## Shared words and formats.

# Short month names, for dates such as "Dec 22".
month-short = { $month ->
    [1] Jan
    [2] Feb
    [3] Mar
    [4] Apr
    [5] May
    [6] Jun
    [7] Jul
    [8] Aug
    [9] Sep
    [10] Oct
    [11] Nov
   *[12] Dec
}
# Full month names, for dates such as "December 2".
month-long = { $month ->
    [1] January
    [2] February
    [3] March
    [4] April
    [5] May
    [6] June
    [7] July
    [8] August
    [9] September
    [10] October
    [11] November
   *[12] December
}
# A day of a month, "Dec 22"; $month is one of the names above.
date-day-month = { $month } { $day }

# Counts, with the noun in the right number.
count-devices = { $count ->
    [one] 1 device
   *[other] { $count } devices
}
count-domains = { $count ->
    [one] 1 domain
   *[other] { $count } domains
}
count-active-f = { $count } active
count-active-m = { $count } active
count-lists = { $count ->
    [one] 1 list
   *[other] { $count } lists
}
count-people = { $count ->
    [one] 1 person
   *[other] { $count } people
}

# The last two names of a list: "devs and home", "a, b and c".
list-and = { $rest } and { $last }

# How long ago something happened.
ago-now = now
ago-minutes = { $n } min ago
ago-hours = { $n } h ago
ago-yesterday = yesterday
ago-days = { $n ->
    [one] 1 day ago
   *[other] { $n } days ago
}
ago-weeks = { $n ->
    [one] 1 week ago
   *[other] { $n } weeks ago
}
ago-months = { $n ->
    [one] 1 month ago
   *[other] { $n } months ago
}
ago-over-a-year = over a year ago
