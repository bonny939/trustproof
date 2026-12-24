# Security testing authorization (draft for legal review)

Between [client legal name] ("the Client") and [provider legal name] ("the Tester").

## 1. Permission
The Client gives the Tester permission to test the systems listed in section 2
for weaknesses in access control, using TrustProof and manual checks, between
[start date and time] and [end date and time], [time zone].

The Client confirms that it owns these systems or has written permission from
their owner, and has told any hosting provider whose rules require notice.

## 2. Scope
| System | Address | Environment | Tests that change data allowed? |
|---|---|---|---|
| [name] | [https://...] | [staging or production] | [yes or no] |

Anything not listed is out of scope. Tests that change data are never run on
production.

## 3. How testing is done
- The Client supplies test accounts and test records. Real customer data is not
  used as test data.
- The Tester sends no more than [number] requests a second.
- The Tester does not run denial-of-service tests, social engineering or
  physical tests.
- The Client keeps current backups of every system in scope.

## 4. Stopping
Either side can stop testing at any time. Contacts, available during testing:
Client: [name, phone, email]. Tester: [name, phone, email].

## 5. Findings and data
The Tester reports a critical finding within [24] hours of confirming it.
Findings are confidential and shared only with the people the Client names. The
Tester deletes captured data within [30] days of the final report.

## 6. What the report means
The report describes what was tested, as it was on the test dates. It is not a
guarantee that the systems have no other weaknesses.

## 7. Liability and governing law
[For the lawyer: limit of liability, indemnity, insurance, governing law.]

Signed for the Client: ____________________ Name, title, date:

Signed by the Tester: ____________________ Name, title, date:
