# Reentrancy Attack Vulnerability

## Overview

Reentrancy is one of the most notorious vulnerabilities in Solidity smart contracts. It occurs when an external call to an untrusted contract allows that contract to re-enter the calling function **before the original call completes its state updates**.

The root cause is an incorrect operation order. A typical withdrawal function performs three steps:

1. **Check** — Read the caller's balance
2. **Interact** — Send ETH to the caller via an external call
3. **Effect** — Update the balance to zero

When the recipient is a malicious contract, the ETH transfer triggers its `receive()` or `fallback()` function. At this point, the balance has **not yet been zeroed** (step 3 hasn't executed). The attacker uses this callback to recursively call `withdraw()` again — each iteration sees the same un-updated balance and sends more ETH, draining the contract entirely.

This vulnerability was responsible for the infamous **The DAO hack (2016)**, where 3.6 million ETH (~$60M) was stolen, directly causing the Ethereum/Ethereum Classic hard fork.

## Demonstration

The following Foundry test illustrates the vulnerability:

- A `VulnerableBank` contract accepts deposits and allows withdrawals using the Check-Interact-Effect order.
- Three users (Alice, Bob, Charlie) deposit 5 ETH each into the vulnerable bank.
- An `Attacker` contract deposits 1 ETH as seed funds, then calls `withdraw()`.
- The ETH transfer triggers the attacker's `receive()`, which recursively calls `withdraw()`.
- The balance is never zeroed during recursion, so the attacker drains all 15 ETH.
- The `SecureBank` contract demonstrates the fix using Checks-Effects-Interactions pattern plus a `nonReentrant` modifier.

### Attack Flow

```text
withdraw()           balance = 1 ETH
  └→ send 1 ETH → receive()
                    └→ withdraw()           balance = 1 ETH (not zeroed!)
                        └→ send 1 ETH → receive()
                                      └→ withdraw()           balance = 1 ETH (not zeroed!)
                                          └→ send 1 ETH → receive()
                                                        └→ ... recursion until bank is empty
                                          balances = 0  ← executed last (too late)
                        balances = 0      ← executed last (too late)
  balances = 0          ← executed last (too late)
```

## Mitigation

### Recommended: Checks-Effects-Interactions Pattern

Always update state **before** making external calls:

```solidity
function withdraw() external {
    uint256 amount = balances[msg.sender]; // 1. Check
    require(amount > 0, "No balance");

    balances[msg.sender] = 0; // 2. Effect (state updated first!)

    (bool ok,) = msg.sender.call{value: amount}(""); // 3. Interact (safe now)
    require(ok, "Transfer failed");
}
```

Even if the attacker re-enters `withdraw()`, the balance is already zero, so the check fails immediately.

### Defense-in-Depth: Reentrancy Guard

Add a mutex lock to prevent any reentrant call:

```solidity
uint256 private _locked = 1;

modifier nonReentrant() {
    require(_locked == 1, "Reentrant call detected");
    _locked = 2;
    _;
    _locked = 1;
}

function withdraw() external nonReentrant {
    // ...
}
```

OpenZeppelin's `ReentrancyGuard` uses this exact pattern.

### Best Practices

- **Always follow Checks-Effects-Interactions** — This is the most fundamental rule of Solidity security.
- **Use a reentrancy guard** — Provides defense-in-depth even if CEI is accidentally violated.
- **Avoid `transfer`/`send` as a reentrancy defense** — These only forward 2300 gas, which is unreliable after EIP-1884 and may break legitimate recipient contracts.
- **Audit all external calls** — Any `call` to an untrusted address is a potential reentry point.
- **Consider ERC777/ERC721 hooks** — Token standards with callbacks can enable cross-contract reentrancy even without direct ETH transfers.

## Running the Test

```bash
forge test --match-contract ReentrancyTest -vvv
```

The `-vvv` flag displays detailed logs showing the recursive exploitation flow and the secure bank's defense mechanism.

## Expected Output

```bash
Ran 4 tests for test/Reentrancy.t.sol:ReentrancyTest
[PASS] test_FullExploitScenario() (gas: 605481)
Logs:
  === Full Exploit: Reentrancy Drain ===

  Total deposits: 9 ETH (3 from Alice, 3 from Bob, 3 from Charlie)
  Bank balance: 9 ETH

  Attacker seed: 1 ETH
  Attacker calls attack()...

    withdraw() #1: balance=1 ETH, sends 1 ETH, triggers receive()
      withdraw() #2: balance=1 ETH (not zeroed!), sends 1 ETH, triggers receive()
        withdraw() #3: balance=1 ETH (not zeroed!), sends 1 ETH, triggers receive()
          ... recursion continues until bank is empty ...

  Result:
    Bank balance: 0 ETH (fully drained)
    Attacker profit: 9 ETH
    Attacker total: 10 ETH (9 stolen + 1 seed)

  RUG PULL COMPLETE: Attacker drained 9 ETH with only 1 ETH seed

[PASS] test_SecureReentrancyDefense() (gas: 110342)
Logs:
  === Secure Bank: Reentrancy Defense ===

  Bank balance after deposits: 15 ETH

  Alice withdraws 5 ETH legitimately
  Alice balance before: 5 ETH
  Alice balance after: 10 ETH

  Secure withdrawal succeeded: balance zeroed before transfer
  Bank remaining balance: 10 ETH

[PASS] test_SecureReentrancyGuard() (gas: 48328)
Logs:
  === Secure Bank: Reentrancy Guard Test ===

  Alice deposits 1 ETH
  Attempting reentrant withdrawal (should revert)...
  Second withdrawal correctly reverted: balance already zeroed
  Reentrancy guard effective: no recursive calls possible

[PASS] test_VulnerableReentrancyExploit() (gas: 657676)
Logs:
  === Vulnerable Bank: Reentrancy Exploit ===

  Bank balance after deposits: 15 ETH
  Alice deposit: 5 ETH
  Bob deposit: 5 ETH
  Charlie deposit: 5 ETH

  Attacker seed: 1 ETH
  Bank balance before attack: 15 ETH
  Attacker balance before attack: 1 ETH

  Attack completed!

  Bank balance after attack: 0 ETH
  Attacker balance after attack: 16 ETH
  Attacker profit: 15 ETH

  EXPLOIT: Attacker drained all 15 ETH from the bank with only 1 ETH seed

Suite result: ok. 4 passed; 0 failed; 0 skipped; finished in 6.73ms (5.93ms CPU time)
```

The logs confirm:

- **Vulnerable contract:** Attacker drains all 15 ETH with only 1 ETH seed via recursive re-entry
- **Secure contract:** Balance is zeroed before transfer, preventing any reentrancy
- **Reentrancy guard:** Second withdrawal correctly reverts — state already updated

## Real-World Impact

Reentrancy has caused some of the largest exploits in blockchain history:

| Incident | Year | Loss | Attack Vector |
|----------|------|------|---------------|
| **The DAO** | 2016 | 3.6M ETH (~$60M) | Classic single-function reentrancy |
| **Cream Finance** | 2021 | $130M | Cross-contract reentrancy via ERC777 |
| **Fei Protocol** | 2022 | $80M | Read-only reentrancy on price oracle |
| **dForce Lend** | 2020 | Discovered pre-exploit | ERC777 token hook reentrancy |

### Reentrancy Variants

| Type | Description |
|------|-------------|
| **Single-function** | The classic case — same function re-enters itself recursively |
| **Cross-function** | Two functions share state; function A's external call allows re-entry into function B |
| **Cross-contract** | Token hooks (ERC777 `tokensReceived`, ERC721 `onERC721Received`) enable reentry across contracts |
| **Read-only** | A view function returns stale data during an external call, misleading dependent protocols |

**Key takeaway:** Any external call to an untrusted address is a reentry point. Always follow Checks-Effects-Interactions and use a reentrancy guard for defense-in-depth.
