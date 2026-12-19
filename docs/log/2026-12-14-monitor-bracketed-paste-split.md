# Bracketed paste mode split across monitor output chunks

## Problem

The monitor adds the bracketed paste markers to a host paste only after it
sees the guest enable bracketed paste (`\e[?2004h`). The scan looked at each
guest output chunk alone. A shell sends the sequence again on each prompt, so
a miss corrected itself. Full-screen programs such as Claude Code send it one
time at startup. When the sequence was split between two chunks, pastes went
to the program without markers for the whole session.

## Change

The scan keeps the last seven bytes of the previous chunk and also checks the
boundary between the chunks. A TUI test splits the enable sequence at each
position and sends the disable sequence one byte at a time.
