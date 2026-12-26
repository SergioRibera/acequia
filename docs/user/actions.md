# Use the app from other programs

On Linux, other programs can ask the app to do what you do in it: an AI
assistant, a launcher such as KRunner, or a script. It works through
[App Actions](https://github.com/app-actions/app-actions), a draft: a small
service of your session, the broker, that has to be installed apart. Without
it, nothing changes.

For example, you can ask an assistant which devices are connected, to send
your traffic through an exit node, or to write an access rule.

## Who decides

- acequia is off for other programs until you allow it. The broker asks the
  first time.
- What only shows something, or is easy to undo, then runs without asking
  again.
- The broker asks **every time** before an action that lowers your
  protection, reaches other people or cannot be undone: disconnecting,
  turning off the DNS filter, asking an administrator for something, and
  everything an administrator changes. The dialog shows what was asked for.
- Other programs can do what you can do, and nothing else: the coordinator
  checks your role, and changes that need a second administrator still wait
  for one.

## What stays in the app

- Joining a network. A program can open an invitation; you confirm it in the
  window.
- Switching networks when your traffic would leave outside the exit node.
- Creating API tokens, webhooks and directory credentials: they come with a
  secret. No action returns one. The link of a new invitation goes to your
  clipboard, for two minutes, and not to the program that asked.

Once you allow acequia, a program can also read the names the DNS filter
blocked on this computer, which tell what you tried to open. The DNS tab turns
off that history.

The list of actions is in
[linux/rs.sergioribera.acequia.json](../../linux/rs.sergioribera.acequia.json).
