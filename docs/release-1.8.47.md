# DebTik 1.8.47

## AeroHUB pool validation

- Refuses to assign the shared AeroHUB gateway when its pool overlaps an
  existing router route, including Babel/BGP and connected routes.
- Reports the conflicting prefix and interface so operators can select an
  unused overlay subnet without replacing an existing route.

## Upgrade

Upgrade to **1.8.47**, then select a tunnel pool that is not already routed by
the router and does not overlap the pushed routes. Save the gateway IP inside
that pool, then create fresh client profiles.
