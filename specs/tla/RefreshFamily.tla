-------------------------- MODULE RefreshFamily --------------------------
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS MaxGen, Tabs
Tokens == 1..MaxGen
None == 0
VARIABLES activeToken, graceToken, graceExpired, familyRevoked, usedTokens,
          inFlightTabs, issuedTokens, expiredTokens, replayed
vars == <<activeToken, graceToken, graceExpired, familyRevoked, usedTokens,
          inFlightTabs, issuedTokens, expiredTokens, replayed>>

Init ==
  /\ activeToken = None /\ graceToken = None /\ graceExpired = {}
  /\ familyRevoked = FALSE /\ usedTokens = {} /\ issuedTokens = {}
  /\ inFlightTabs = [t \in Tabs |-> None] /\ expiredTokens = {}
  /\ replayed = FALSE

Login ==
  /\ issuedTokens = {} /\ ~familyRevoked
  /\ activeToken' = 1 /\ issuedTokens' = {1}
  /\ UNCHANGED <<graceToken, graceExpired, familyRevoked, usedTokens,
                 inFlightTabs, expiredTokens, replayed>>

TabRefreshStart(t) ==
  /\ activeToken # None /\ ~familyRevoked /\ inFlightTabs[t] = None
  /\ inFlightTabs' = [inFlightTabs EXCEPT ![t] = activeToken]
  /\ UNCHANGED <<activeToken, graceToken, graceExpired, familyRevoked,
                 usedTokens, issuedTokens, expiredTokens, replayed>>

TabRefreshComplete(t) ==
  /\ LET token == inFlightTabs[t] IN
     /\ token # None
     /\ inFlightTabs' = [inFlightTabs EXCEPT ![t] = None]
     /\ IF familyRevoked
           THEN UNCHANGED <<activeToken, graceToken, graceExpired, familyRevoked,
                            usedTokens, issuedTokens, expiredTokens, replayed>>
        ELSE IF token \in usedTokens /\ token \in graceExpired
           THEN /\ familyRevoked' = TRUE /\ activeToken' = None
                /\ replayed' = TRUE
                /\ UNCHANGED <<graceToken, graceExpired, usedTokens,
                               issuedTokens, expiredTokens>>
        ELSE IF token = activeToken /\ token \notin expiredTokens /\ Cardinality(issuedTokens) < MaxGen
           THEN /\ activeToken' = Cardinality(issuedTokens) + 1
                /\ issuedTokens' = issuedTokens \cup {activeToken'}
                /\ graceToken' = token /\ usedTokens' = usedTokens \cup {token}
                /\ UNCHANGED <<graceExpired, familyRevoked, expiredTokens, replayed>>
        ELSE UNCHANGED <<activeToken, graceToken, graceExpired, familyRevoked,
                         usedTokens, issuedTokens, expiredTokens, replayed>>

GraceWindowExpire(token) ==
  /\ token \in usedTokens \ graceExpired
  /\ graceExpired' = graceExpired \cup {token}
  /\ UNCHANGED <<activeToken, graceToken, familyRevoked, usedTokens,
                 inFlightTabs, issuedTokens, expiredTokens, replayed>>

StolenTokenReplay(token) ==
  /\ ~familyRevoked /\ token \in usedTokens \cap graceExpired
  /\ familyRevoked' = TRUE /\ activeToken' = None /\ replayed' = TRUE
  /\ UNCHANGED <<graceToken, graceExpired, usedTokens, inFlightTabs,
                 issuedTokens, expiredTokens>>

LogoutAll ==
  /\ issuedTokens # {} /\ ~familyRevoked
  /\ familyRevoked' = TRUE /\ activeToken' = None
  /\ UNCHANGED <<graceToken, graceExpired, usedTokens, inFlightTabs,
                 issuedTokens, expiredTokens, replayed>>

ExpireActive ==
  /\ activeToken # None /\ ~familyRevoked
  /\ expiredTokens' = expiredTokens \cup {activeToken} /\ activeToken' = None
  /\ UNCHANGED <<graceToken, graceExpired, familyRevoked, usedTokens,
                 inFlightTabs, issuedTokens, replayed>>

Next == Login \/ LogoutAll \/ ExpireActive
        \/ (\E t \in Tabs: TabRefreshStart(t) \/ TabRefreshComplete(t))
        \/ (\E token \in Tokens: GraceWindowExpire(token) \/ StolenTokenReplay(token))

TypeOK == /\ activeToken \in Tokens \cup {None} /\ graceToken \in Tokens \cup {None}
          /\ graceExpired \subseteq Tokens /\ usedTokens \subseteq Tokens
          /\ issuedTokens \subseteq Tokens /\ expiredTokens \subseteq Tokens
          /\ familyRevoked \in BOOLEAN /\ replayed \in BOOLEAN
          /\ inFlightTabs \in [Tabs -> Tokens \cup {None}]
RevokedFamilyStaysDead == familyRevoked => activeToken = None
SingleActiveToken == activeToken = None \/ activeToken \in issuedTokens \ usedTokens
NoReuseResurrection == replayed => familyRevoked
NoExpiredSuccessor == activeToken = None \/ activeToken \notin expiredTokens
Inv == TypeOK /\ RevokedFamilyStaysDead /\ SingleActiveToken
       /\ NoReuseResurrection /\ NoExpiredSuccessor
RefreshesResolve == \A t \in Tabs: [](inFlightTabs[t] # None => <>(inFlightTabs[t] = None))
RevocationIsPermanent == [][familyRevoked => (familyRevoked' /\ issuedTokens' = issuedTokens)]_vars
Spec == Init /\ [][Next]_vars /\ \A t \in Tabs: WF_vars(TabRefreshComplete(t))
=============================================================================
