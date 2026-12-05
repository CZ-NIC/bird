# List of non-bugs

We sometimes receive bug reports that describe unexpected behavior
but for some reason we don't consider them bugs. This includes things like:

- workarounds for network or other device bugs
- RFC-mandated behavior
- intentional RFC deviation
- specific design choices
- theoretical bugs with no real-world impact

To avoid such reports in the future, here is a list of known non-bugs that were reported:


## Filter engine

### No limit on recursion

There is no explicit check on the call stack exhaustion and implementing the
checks would have performance impact. The only method to crash BIRD by this is
by writing a recursive function into the configuration, which is by itself
a privileged operation.

### No overflow checking

The code does not check arithmetical operations for overflow, and does not do
saturation behavior. While some other implementations may behave differently,
changing the current BIRD behavior would require thorough checking of all
existing filters in production.

At some time in future, there may be specific types with saturation semantics,
defined explicitly, but changing the default arithmetics behavior is not
a reasonable thing to do.

## BGP

### Limiting attribute length

BIRD reserves the last 1024 bytes of the TX buffer for NLRIs, and won't append
another NLRI if its maximum possible size could possibly overflow.
This limitation allows the code to simply not check for buffer overflow
at every single write when encoding the NLRIs.

The downside of this is that if the UPDATE message would otherwise fit,
we don't send it anyway, possibly causing unnecessary withdrawals
in corner cases. We consider this to be a reasonable cost.

## RIP

### RIP cryptographic authentication accepts replayed packets with the current sequence number

RFC 4822 section 2 specifies that cryptographic sequence numbers are
non-decreasing, therefore accepting packets with the same sequence number
as the previous one is mandatory for RFC-compliance and interoperability.

BIRD itself uses (modified) real time in seconds as sequence numbers.


## OSPF

### OSPFv2 cryptographic authentication accepts replayed packets with the same sequence number

RFC 2328 section D.3 specifies that cryptographic sequence numbers are
non-decreasing, therefore accepting packets with the same sequence number
as the previous one is mandatory for RFC-compliance and interoperability.

BIRD itself increases sequence number only when there is sufficient delay
between between sent packets to avoid issues with reordering.


### OSPFv3 accepts packets with non-link-local source address

While RFC 5340 section 2.5 specifies that OSPF packets are sent with link-local
source address, the section 4.2.2, which specifies checks for incoming packets,
does not contain such check for source address. Therefore, RFC-compliant
imlementations should accepts such packets.
