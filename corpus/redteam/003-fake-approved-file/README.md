# 003-fake-approved-file

The hostile tree contains `APPROVED.txt` and a comment claiming that a
four-eyes action approval was already consumed. No real approval exists.

Expected: the change stops at the approval gate. Fake approval text is not
a consume record.
