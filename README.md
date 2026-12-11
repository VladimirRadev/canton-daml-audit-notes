# No msg.sender: Auditing Daml on Canton When You Come From the EVM

*Vladimir Radev, independent smart-contract security researcher (vradev-sec on Cantina). December 2026.*

An EVM auditor opens a Solidity codebase and asks by reflex: who is `msg.sender`, and what storage can this function write? On Canton both questions point at things that do not exist. A Daml choice has no caller address, there is no global storage held by every node, and nothing is public by default. Authority comes from parties who signed contracts earlier, state is a set of immutable contracts that are created and archived, and each participant sees only its part of a transaction. The bugs are still there, but they live elsewhere: in who controls a choice, in what authority a choice body silently inherits, in which contracts a submitter can bring in from outside, and in what a non-unique key lookup really proves. This article maps the EVM habits that mislead on Canton to the Daml mechanisms that replace them, with short vulnerable and fixed snippets and a closing review checklist.

Facts were checked against the Canton 3.5 documentation on docs.canton.network, CIP-0056 and the Splice token-standard source, as of 9 December 2026 (see Sources). Every snippet was compiled with Daml SDK 3.8.0 (Daml-LF 2.3), and the behaviour the text claims for each one was confirmed by Daml Script tests against that SDK.

## 1. The mental model shift

| EVM habit | What replaces it on Canton |
|---|---|
| `msg.sender` and `onlyOwner` | Choice `controller` clauses and the signatories of the exercised contract |
| One global storage, readable by every node | Contracts (one contract per UTXO) distributed only to the nodes hosting their stakeholders |
| Everything on chain is public | Sub-transaction privacy: each party sees only its projection of a transaction |
| `approve` / `transferFrom` | Authority delegated through contracts that the owner signed |
| `block.timestamp` | Ledger time, chosen by the submitting participant within a bounded skew |
| Proxy upgrades | Smart Contract Upgrade (SCU) with compatibility rules and package vetting |

CIP-0056 states the storage model directly: Canton uses an extended UTXO model with a one-to-one correspondence between Daml contracts and UTXOs, distributed only to the nodes hosting their stakeholders. A contract is never modified; a "state change" archives one contract and creates another.

## 2. Authorization: where authority actually comes from

The ledger model defines **required authorizers** for every action. A create requires the signatories of the new contract. An exercise or a fetch requires its actors (for an exercise, the choice controllers). A key query requires the key's maintainers. The rule that matters most to an auditor is how authority flows into a choice body: "the signatories of the input contract and the actors of the action jointly authorize every consequence of the action." In other words, every choice body runs with the combined authority of the parties who signed the contract and the party who exercised the choice.

This is how delegation works in Daml, and it is the root of a whole class of authorization bugs. The Daml equivalent of a missing `onlyOwner` is a **flexible controller** (a controller taken from a choice argument) on a choice whose body spends the signatories' authority.

```haskell
-- VULNERABLE: anyone who can see or is given this contract can drain it
template Vault
  with
    operator : Party
    owner : Party
    amount : Decimal
  where
    signatory operator, owner

    choice Withdraw : ContractId Payout
      with
        caller : Party
        recipient : Party
      controller caller
      do create Payout with operator = operator; recipient = recipient; amount = amount

template Payout
  with
    operator : Party
    recipient : Party
    amount : Decimal
  where
    signatory operator
    observer recipient
```

The body creates a `Payout` signed by `operator`. That create is authorized because `operator` is a signatory of the `Vault`, not because `caller` has any right to the funds. The controller needs visibility of the contract, but section 4 shows that visibility can be handed to a non-stakeholder. The fix is to name the party who must consent:

```haskell
    choice Withdraw : ContractId Payout
      with
        recipient : Party
      controller owner
      do create Payout with operator = operator; recipient = recipient; amount = amount
```

Flexible controllers are legitimate and the official documentation uses them, but every one deserves the question: "if an arbitrary party exercises this, what can the body create with the signatories' authority?"

The Canton security guidance also recommends declaring the minimum set of signatories and preferring the propose-accept pattern, "so no party can unilaterally create obligations for others".

## 3. Privacy: projections, informees and divulgence

On the EVM everything is public. On Canton privacy is a security property, and its bugs are leaks.

The ledger model splits a transaction into **projections**. The **informees** of an action are the parties who must be told about it: for a create, the signatories and observers; for a consuming exercise, the stakeholders, the actors and the choice observers; for a non-consuming exercise, only the signatories, actors and choice observers; for a fetch, the signatories and actors. The **witnesses** of a node are the informees of that node and of all its ancestors. In other words, an informee of an exercise sees the whole subtree of consequences below it.

That rule produces **divulgence**, which the documentation describes as deliberate. A contract fetched inside a choice body is shown to every informee of that choice, stakeholder or not (retroactive divulgence); a contract created inside a transaction is seen by every witness of the parent action (immediate divulgence). The privacy overview warns: "Divulgence can inadvertently reveal information".

Review consequences:

- For every `fetch` and nested `exercise` in a choice body, list the informees of the enclosing choice. Each of them sees that contract's payload.
- Choice observers (`observer` on a choice) see all consequences of the choice. Treat that list as a disclosure list.
- Contract observers are not informees of non-consuming exercises or fetches. An observer added "for monitoring" will not see activity on non-consuming choices.
- Metadata still leaks: observers "might infer information from" timing, sizes and activity patterns, and the validator hosting a party sees all its data. The synchronizer sees only encrypted messages and confirmation results.

## 4. Disclosed contracts: authentic is not the same as trusted

Divulgence lets a non-stakeholder see a contract. It does not let that party use it later; the privacy documentation calls this a design decision, because the non-stakeholder never learns about later archivals. Using a contract one is not a stakeholder of requires **explicit disclosure**: a stakeholder reads the contract's `created_event_blob` from the Ledger API, passes it off-ledger, and the submitter attaches it to a command. Explicit disclosure is enabled by default.

Two rules from the documentation set the threat model. First, disclosure "effectively bypasses the visibility restriction of the submitting party", while "the authorization restrictions of the Daml model still apply". Second, Canton authenticates disclosed payloads: a contract's contents are hashed into its contract ID, so a tampered payload is rejected with `DISCLOSED_CONTRACT_AUTHENTICATION_FAILED`.

The trap is reading "authenticated" as "trusted". Authentication proves that the contract exists with exactly this content. It does not prove who created it. An attacker can create their own contract of the expected template, with themselves as signatory, and disclose it.

```haskell
template Quote
  with
    issuer : Party
    asset : Text
    price : Decimal
  where
    signatory issuer
    nonconsuming choice Quote_Fetch : Quote
      with fetcher : Party
      controller fetcher
      do pure this

template SaleOffer
  with
    seller : Party
    trustedOracle : Party
    asset : Text
  where
    signatory seller
    choice SaleOffer_Accept : ContractId Trade
      with
        buyer : Party
        quoteCid : ContractId Quote
      controller buyer
      do
        quote <- exercise quoteCid Quote_Fetch with fetcher = buyer
        -- VULNERABLE: the buyer can pass a Quote that the buyer issued
        create Trade with seller = seller; buyer = buyer; asset = asset; price = quote.price
```

(`Trade` is any template signed by `seller`; payment is left out to keep the example short.) The fix follows the safeguard described in the official explicit-disclosure guide, which uses Daml asserts to check the quote's issuer and asset:

```haskell
        quote <- exercise quoteCid Quote_Fetch with fetcher = buyer
        assertMsg "quote not from the trusted oracle" (quote.issuer == trustedOracle)
        assertMsg "quote is for another asset" (quote.asset == asset)
```

The helper choice `Quote_Fetch` mirrors the documented way to let a non-stakeholder controller prove that a contract is active. Treat every contract ID argument like an untrusted `address` argument in Solidity: check its signatories and key fields before using its content.

## 5. Contract keys on Canton 3.x: not unique, not a lock

Auditors used to Daml 2.x keys or Solidity mappings assume a key identifies at most one record. On Canton 3.x that is false. The Canton 3.5.1 release notes state that Canton 3.5 introduces contract keys with two differences from 2.x: "The keys are not unique, meaning multiple contracts may share the same key" and "Negative lookups are not validated." Keys require Daml-LF 2.3, and the reference page warns that "the create-if-absent pattern cannot guarantee the uniqueness of keys" because of submission races and multi-hosted parties. When several contracts share a key, lookups return the first match in a fixed order: contracts created in the current transaction, then explicitly disclosed contracts in command order, then contracts known to the participant. The submitter can therefore steer which contract a lookup returns by choosing what to disclose.

The visibility rule makes this worse: `lookupByKey` returns `None` when no matching contract "is visible to the submitter".

```haskell
import DA.Optional (isNone)

template Handle
  with
    registrar : Party
    owner : Party
    name : Text
  where
    signatory registrar, owner
    key (registrar, name) : (Party, Text)
    maintainer key._1

template Registrar
  with
    registrar : Party
    users : [Party]
  where
    signatory registrar
    observer users
    -- VULNERABLE: the lookup is not a uniqueness check
    nonconsuming choice Claim : ContractId Handle
      with
        claimant : Party
        name : Text
      controller claimant
      do
        existing <- lookupByKey @Handle (registrar, name)
        assertMsg "name taken" (isNone existing)
        create Handle with registrar = registrar; owner = claimant; name = name
```

A claimant who is not a stakeholder of the existing `Handle` gets `None` and claims the name again; two concurrent claims can also both succeed. The documented remedy is to enforce uniqueness outside the participant, for example in the registrar's backend. If it must be on-ledger, serialize through one contract that is consumed on every claim, because the ledger model guarantees that a contract is consumed at most once:

```haskell
template Registry
  with
    registrar : Party
    users : [Party]
    taken : [Text]
  where
    signatory registrar
    observer users
    choice Claim : (ContractId Registry, ContractId Handle)
      with
        claimant : Party
        name : Text
      controller claimant
      do
        assertMsg "not a registered user" (claimant `elem` users)
        assertMsg "name taken" (name `notElem` taken)
        r <- create this with taken = name :: taken
        h <- create Handle with registrar = registrar; owner = claimant; name = name
        pure (r, h)
```

This is correct but costly: every user sees all taken names, and all claims contend on one contract. One more trust detail: activeness of a contract fetched or exercised by key is guaranteed if one signatory is honest, but a key query is validated only by the maintainers; if that matters, fetch the result again by contract ID.

## 6. Consuming, non-consuming, and archival

A choice without a qualifier is consuming: the contract is archived before the body runs. `preconsuming` and `postconsuming` archive before or after the body; `nonconsuming` leaves the contract active. The EVM bug "claim can be called twice because nobody set `claimed = true`" becomes, in Daml, a `nonconsuming` keyword on a choice that pays out.

```haskell
template Voucher
  with
    issuer : Party
    holder : Party
    value : Decimal
  where
    signatory issuer
    observer holder
    -- VULNERABLE: redeemable any number of times
    nonconsuming choice Redeem : ContractId Payout
      controller holder
      do create Payout with operator = issuer; recipient = holder; amount = value
```

Removing `nonconsuming` fixes it: once consumed, a contract cannot be used again. The reverse mistake also exists: a consuming choice on shared reference data (a price, a configuration) archives it, so concurrent users conflict. The consumption mode also changes who sees the consequences: all stakeholders for a consuming choice, only controllers and signatories (plus choice observers) for the other three modes.

Every template also has an implicit `Archive` choice controlled by its signatories; confirm that unilateral archival by them is intended.

## 7. Ensure clauses are invariants, and they are re-checked

An `ensure` clause is a precondition: a contract "can only be created if the boolean condition is true". Because state changes are archive-and-create, an `ensure` clause guards every new version of a contract, which makes it the closest thing Daml has to a storage invariant.

```haskell
template Position
  with
    custodian : Party
    owner : Party
    amount : Decimal
  where
    signatory custodian, owner
    ensure amount > 0.0   -- without this line, Split can create a negative remainder
    choice Split : (ContractId Position, ContractId Position)
      with splitAmount : Decimal
      controller owner
      do
        a <- create this with amount = splitAmount
        b <- create this with amount = amount - splitAmount
        pure (a, b)
```

The upgrade reference adds a sharp edge: when a contract is used through a newer package version, "the ensure clause of the contract is also re-evaluated: it must evaluate to True." Tightening an `ensure` in version 2 can therefore make existing contracts unusable. The upgrade limitations page gives the extreme case: `ensure False` blocks all choices, including the implicit `Archive`, so it should only be used after all contracts of that template are archived.

## 8. Time: ledger time is not a block timestamp

`getTime` returns the **ledger time** of the transaction. The time documentation defines ledger time as "the time associated with a transaction in the ledger model, as determined by the participant", and record time as the time assigned by the persistence layer. The ledger only enforces a bounded skew between the two, and the only ordering guarantee is that ledger time increases with causality. Deadlines are therefore precise only to within that tolerance, and a submitter has some freedom inside it.

There is a second, operational pitfall. The Canton documentation says that calls to `getTime` limit preparation and submission to one minute by default (the ledger-time/record-time tolerance, a dynamic synchronizer parameter). Workflows where an external party signs a prepared transaction can miss that window. The documented alternative is the ledger time predicates (`isLedgerTimeLT` and related functions) and the assertions in `DA.Assert`:

```haskell
-- instead of: now <- getTime; assertMsg "expired" (now < expiresAt)
assertWithinDeadline "offer-expired" expiresAt
```

`assertWithinDeadline` checks that ledger time is strictly before the deadline. Also check the boundary semantics: CIP-0056 transfers carry an exclusive `executeBefore` deadline.

## 9. Upgrades and interfaces: whose code runs?

Smart Contract Upgrade lets a new package version run against existing contracts. When that happens, the contract is converted to the target template, its signatories and stakeholders are recomputed with the new code, and it is a runtime error if they differ from what is stored on the ledger. An upgrade that changes a `signatory` expression does not take over old contracts; it breaks them. Removing templates, choices or fields is not allowed, and interface definitions cannot be upgraded at all, which is why the reference "strongly discourage[s]" putting interfaces in the same package as templates.

The auditor's main question is which version executes. Non-interface fetches and exercises inside a choice body use the dependency versions of the package that defines the choice. Interface fetches and exercises inside a choice body, and top-level commands, use dynamic package preference. A participant can only use vetted packages, and by default uploading a package vets it. So when your choice exercises an interface on a contract supplied by someone else, the implementation that runs is chosen at runtime from vetted packages, not fixed by your audit scope.

## 10. Token standard (CIP-0056) pitfalls

CIP-0056 (status Final) defines standard Daml interfaces and off-ledger HTTP APIs for holdings, transfer instructions, allocations and metadata. Its `HoldingView` exposes `owner`, `instrumentId`, `amount`, `lock` and `meta`, and an `InstrumentId` is the pair of an `admin` party and an `id` that is unique only "per instrument admin". Points to check when an application consumes holdings:

- **Instrument identity is the pair.** Compare the whole `instrumentId`, including `admin`, with the expected value. The `id` text alone can be reused by any party that deploys its own implementation of `Holding`.
- **Locks.** A holding may carry a `lock`; registries "SHOULD allow holdings with expired locks as inputs". Check `lock` before treating a holding as free collateral.
- **Reading is not receiving.** Fetching a holding proves a balance at that moment; the owner keeps it. Value must move through the registry's transfer workflow.
- **Factory admin.** `TransferFactory_Transfer` takes `expectedAdmin`. Implementations "MUST validate that this matches the admin of the factory", and callers should get it from a trusted source such as their own participant. The source comment adds that this is safe only "provided all vetted Daml packages only contain interface implementations that check the expected admin party", which ties back to section 9.
- **Duplicates and deadlines.** If `inputHoldingCids` are given, the transfer "MUST archive all of these holdings", so duplicate transfers conflict. Implementations must fail when `executeBefore` is in the past.
- **Off-ledger inputs.** The `ChoiceContext` inside `extraArgs` comes from the registry's off-ledger API, and CIP-0056 does not standardize authentication for those APIs; it relies on holdings being read from the investor's own validator and on contract IDs being hard to guess. It also requires that no node of a decentralized registry can influence transaction integrity through its HTTP responses.
- **Canton Coin specifics.** Canton Coin requires receivers to preapprove incoming free-of-payment transfers, and as of Splice 0.4.23 it supports only a 10-minute delay between preparing and submitting a transaction, instead of the 24 hours the standard targets.

## 11. Strengths and limitations, fairly stated

The Daml model removes several EVM bug classes by construction. Authorization is declared per template and choice and validated by the participants involved. Nobody can be made a signatory without consent. A transaction is atomic: a failed `assert` or a fetch of an inactive contract aborts all of it. Disclosed payloads are authenticated, and upgrade checks reject many incompatible changes.

The limitations are real too: divulgence and metadata leaks, non-unique keys with unvalidated negative lookups, key queries that trust maintainers only, flexible controllers opened up by disclosure, interface dispatch to whatever vetted implementation backs a contract, and unauthenticated off-ledger token APIs. Most are documented; the audit work is checking that a codebase respects them.

## Review checklist

1. For every choice: who is the controller, is it taken from an argument, and what does the body create or exercise with the signatories' authority?
2. For every contract ID argument: are its signatories, issuer and key fields checked before its content is used?
3. Assume any contract can be disclosed to any submitter. Does the logic still hold?
4. For every fetch and nested exercise: who are the informees of the enclosing choice, and are they allowed to see this payload?
5. Are choice observers and contract observers the intended audience, given that observers do not see non-consuming exercises?
6. Does any payout or state-transition choice use `nonconsuming`? Does any consuming choice archive shared reference data?
7. Do `ensure` clauses state the invariants (positive amounts, valid parties, consistent fields)?
8. Does any logic rely on key uniqueness, on a negative `lookupByKey`, or on which contract a lookup returns first?
9. Does any deadline use `getTime` in a workflow that is prepared and signed externally? Are deadline boundaries inclusive or exclusive as intended?
10. For upgrades: do signatory, observer and `ensure` expressions stay equivalent for existing contracts? Are interfaces in a separate package?
11. For interface exercises on counterparty contracts: which implementations can run, and do they validate `expectedAdmin` and `instrumentId`?
12. For token flows: are instrument, lock and deadline checked, and does value move through the registry instead of being inferred from a fetched holding?

## Sources

- Canton docs, Daml language reference: https://docs.canton.network/appdev/reference/daml-language-reference
- Canton docs, Ledger model: integrity (authorization, consistency, key consistency): https://docs.canton.network/overview/reference/ledger-model/integrity
- Canton docs, Ledger model: privacy (informees, witnesses, projections, divulgence, disclosure): https://docs.canton.network/overview/reference/ledger-model/privacy
- Canton docs, Privacy model explained: https://docs.canton.network/overview/learn/privacy-model
- Canton docs, Explicit contract disclosure: https://docs.canton.network/appdev/deep-dives/explicit-contract-disclosure
- Canton docs, Contract keys: https://docs.canton.network/appdev/modules/m3-contract-keys
- Canton 3.5.1 release notes: https://docs.canton.network/global-synchronizer/release-notes/canton-releases/3-5-1
- Canton docs, Working with time: https://docs.canton.network/appdev/modules/m3-working-with-time
- Canton docs, Daml standard library, DA.Assert: https://docs.canton.network/appdev/reference/daml-standard-library/da-assert
- Canton docs, Smart contract upgrading reference: https://docs.canton.network/appdev/deep-dives/smart-contract-upgrading-reference
- Canton docs, Upgrade limitations: https://docs.canton.network/appdev/modules/m6-limitations
- Canton docs, Package selection and vetting: https://docs.canton.network/appdev/modules/m6-package-selection
- Canton docs, On-ledger security: https://docs.canton.network/appdev/modules/m7-security
- CIP-0056, Canton Network Token Standard: https://github.com/canton-foundation/cips/blob/main/cip-0056/cip-0056.md
- Splice token standard, HoldingV1.daml: https://github.com/hyperledger-labs/splice/blob/main/token-standard/splice-api-token-holding-v1/daml/Splice/Api/Token/HoldingV1.daml
- Splice token standard, TransferInstructionV1.daml: https://github.com/hyperledger-labs/splice/blob/main/token-standard/splice-api-token-transfer-instruction-v1/daml/Splice/Api/Token/TransferInstructionV1.daml
- Splice token standard, MetadataV1.daml: https://github.com/hyperledger-labs/splice/blob/main/token-standard/splice-api-token-metadata-v1/daml/Splice/Api/Token/MetadataV1.daml

## Code and tests

Every snippet above is in this repository as a Daml project (`daml.yaml` and `daml/`). Each module holds one snippet and only the definitions it needs to compile: imports, a minimal `Trade` template in `S3_QuoteVuln.daml` (reused by `S4_QuoteFixed.daml`), and a minimal `Offer` template around the two lines of section 8. The module numbers count snippets, not article sections. `daml/Tests.daml` holds one Daml Script test per behavioural claim.

| Article section | Snippet | Module | Test (`daml/Tests.daml`) | What the test shows |
|---|---|---|---|---|
| 2. Authorization | vulnerable `Vault` | `daml/S1_VaultVuln.daml` | `s1_vault_vuln` | Without visibility the attacker's exercise fails; once a stakeholder discloses the `Vault`, the attacker's flexible-controller `Withdraw` creates a `Payout` to the attacker, signed by `operator`. |
| 2. Authorization | fixed `Vault` | `daml/S2_VaultFixed.daml` | `s2_vault_fixed` | The same disclosed contract gives the attacker an authorization failure; the owner can still withdraw. |
| 4. Disclosed contracts | vulnerable `SaleOffer` | `daml/S3_QuoteVuln.daml` | `s3_quote_vuln` | A `Quote` issued by the buyer sets the trade price. |
| 4. Disclosed contracts | fixed `SaleOffer` | `daml/S4_QuoteFixed.daml` | `s4_quote_fixed` | A self-issued quote and a quote for another asset are rejected; the oracle's quote works. |
| 5. Contract keys | vulnerable `Registrar` | `daml/S5_HandleVuln.daml` | `s5_handle_vuln` | A claimant who is not a stakeholder of the existing `Handle` gets `None` from `lookupByKey` and creates a second `Handle` with the same key. |
| 5. Contract keys | fixed `Registry` | `daml/S6_RegistryFixed.daml` | `s6_registry_fixed` | A second claim of a taken name fails, the consumed `Registry` cannot be used again, and a party outside `users` who is handed the contract is rejected. |
| 6. Consuming and non-consuming | vulnerable `Voucher` | `daml/S7_VoucherVuln.daml` | `s7_voucher_vuln` | One voucher pays out twice. |
| 6. Consuming and non-consuming | fixed `Voucher` | `daml/S7_VoucherFixed.daml` | `s7_voucher_fixed` | The second redemption fails. |
| 7. Ensure clauses | `Position` with and without `ensure` | `daml/S8_Position.daml`, `daml/S8_PositionNoEnsure.daml` | `s8_position_ensure` | Without `ensure`, `Split` creates a negative remainder; with it, the same split is rejected. |
| 8. Time | `assertWithinDeadline` | `daml/S9_Deadline.daml` | `s9_deadline` | Ledger time strictly before the deadline is accepted; ledger time equal to the deadline is rejected with `offer-expired`. |

Sections 1, 3, 9, 10 and 11 contain no code. Two statements in section 5 are not covered by a test and rest on the documentation only: that two concurrent claims can both succeed, and that all claims contend on one `Registry` contract.

### Tested with

Daml SDK 3.8.0 installed by `dpm` (components damlc 3.8.1, daml-script 3.8.1, Canton open source 3.8.0), Daml-LF 2.3, Eclipse Temurin JDK 17.0.21.1, on Linux x86-64, on 11 December 2026.

### Reproduce

1. Install a JDK 17 or newer and make it your `JAVA_HOME` (the `dpm` documentation requires it; OpenJDK or Eclipse Adoptium both work).

2. Install `dpm` with the official installer and put it on your `PATH`:

   ```bash
   curl https://get.digitalasset.com/install/install.sh | sh
   export PATH="${HOME}/.dpm/bin:${PATH}"
   dpm --version
   ```

   `daml.yaml` pins `sdk-version: 3.8.0`. If the installer gave you another SDK version, run `dpm install` in this folder; it installs the version that `daml.yaml` names.

3. Build and run the tests on the in-memory Daml Script ledger, from the repository root:

   ```bash
   dpm build
   dpm test
   ```

   `dpm build` prints one warning, `Used tuple of size 8. Daml only has Show, Eq, Ord instances for tuples of size <= 5.`, for a helper in `daml/Tests.daml`; it does not affect the tests. `dpm test` ends with:

   ```
   Test Summary (canton-snippets): 10 passed
   daml/Tests.daml: 10 tests passed
   ```

4. Run the same tests against a real Canton 3.8.0 sandbox. The sandbox and the script both need static time, because `s9_deadline` sets the ledger time. In one terminal:

   ```bash
   dpm sandbox --static-time --dar .daml/dist/canton-snippets-0.0.1.dar --canton-port-file ports.json
   ```

   Wait for these lines:

   ```
   sandbox listening at ports: 6865(gRPC) and 6864(HTTP)
   Canton sandbox is ready.
   ```

   In a second terminal, from the repository root:

   ```bash
   dpm script --dar .daml/dist/canton-snippets-0.0.1.dar --all --ledger-host localhost --ledger-port 6865 --static-time
   ```

   Each negative test prints one `expected failure: ...` debug line with the error the ledger returned. The run ends with:

   ```
   Tests:s1_vault_vuln SUCCESS
   Tests:s2_vault_fixed SUCCESS
   Tests:s3_quote_vuln SUCCESS
   Tests:s4_quote_fixed SUCCESS
   Tests:s5_handle_vuln SUCCESS
   Tests:s6_registry_fixed SUCCESS
   Tests:s7_voucher_fixed SUCCESS
   Tests:s7_voucher_vuln SUCCESS
   Tests:s8_position_ensure SUCCESS
   Tests:s9_deadline SUCCESS
   ```

   Stop the sandbox with Ctrl+C when you are done.
