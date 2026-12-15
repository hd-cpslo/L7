# Reflection

1. **Why a flash crowd resembles DDoS:** Both traffic types raise the total volume, the number of sources, and rates per client.
2. **Legitimate events mitigated:** In simulation B, burst requests were rate-limited because each burst client went over 30 per window. In simulation D1, both 1 req/s clients were blocked because the threshold of 10 was below their rate.
3. **Attack events admitted:** Malicious traffic arriving before detection, or just under the thresholds, made it through.
4. **Harm from identifier blocking:** An IP address could be a part of a big organization. If one student at Cal Poly launched a DDoS attack on a website, blocking the address means that all students at Cal Poly would no longer be able to access this site. This could be abused through IP spoofing to get legitimate clients banned from online services.
5. **Limits of application-level defense:** Once a request has reached the application layer, it has already exhausted some of the resources at the lower layers.
6. **Upstream help:** Having filters on machine systems large enough to handle massive amounts of traffic mean it is possible to filter out some malicious traffic before it reaches the origin.
7. **Tuning:** I tuned the `per_source_threshold` and `violations_before_block` variables. I had to accept rate limiting during flash crowds because otherwise, there were too many incorrect blocks or too many allowed requests.
8. **Use of synthetic IDs:** For this lab, synthetic IDs made it possible to keep results consistent. They would not be useful in real applications because they can easily be faked by attackers.
9. **Missing:** The offline simulation is missing behavior detection at the lower network layers, which means some parameters could be tuned differently if there was additional filtering early on.