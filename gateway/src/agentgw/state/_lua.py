"""Atomic Lua scripts for RedisStateStore. Floats are returned as strings (Redis truncates numbers)."""

TOKEN_BUCKET = """
local cap = tonumber(ARGV[1])
local refill = tonumber(ARGV[2])
local cost = tonumber(ARGV[3])
local now = tonumber(ARGV[4])
local h = redis.call('HMGET', KEYS[1], 't', 'ts')
local tokens = cap
local last = now
if h[1] then
  tokens = tonumber(h[1])
  last = tonumber(h[2])
  tokens = math.min(tokens + math.max(now - last, 0) * refill, cap)
  last = math.max(last, now)
end
local allowed = 0
local retry = 0
if tokens >= cost then
  tokens = tokens - cost
  allowed = 1
elseif cost > cap or refill == 0 then
  retry = -1
else
  retry = (cost - tokens) / refill
end
redis.call('HSET', KEYS[1], 't', string.format('%.17g', tokens), 'ts', string.format('%.17g', last))
local ttl = 86400
if refill > 0 then ttl = math.ceil(cap / refill) + 1 end
redis.call('EXPIRE', KEYS[1], ttl)
return {allowed, string.format('%.17g', retry), string.format('%.17g', tokens)}
"""

# KEYS[1] = entry hash, KEYS[2] = owner index ZSET (member = entry key, score = expiry by clock).
# ARGV: fingerprint, ttl_s, now, has_owner ('1'/'0'), max_per_owner
IDEM_BEGIN = """
local v = redis.call('HMGET', KEYS[1], 'fp', 'st', 'resp')
if v[1] then
  if v[1] ~= ARGV[1] then return {'conflict'} end
  if v[2] == 'done' then return {'done', v[3]} end
  return {'in_flight'}
end
local ttl = tonumber(ARGV[2])
if ARGV[4] == '1' then
  redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', ARGV[3])
  if redis.call('ZCARD', KEYS[2]) >= tonumber(ARGV[5]) then return {'quota'} end
  redis.call('ZADD', KEYS[2], tonumber(ARGV[3]) + ttl, KEYS[1])
  if redis.call('TTL', KEYS[2]) < ttl then redis.call('EXPIRE', KEYS[2], ttl) end
  redis.call('HSET', KEYS[1], 'fp', ARGV[1], 'st', 'in_flight', 'ow', KEYS[2])
else
  redis.call('HSET', KEYS[1], 'fp', ARGV[1], 'st', 'in_flight')
end
redis.call('EXPIRE', KEYS[1], ttl)
return {'new'}
"""

# ARGV: encoded response, ttl_s, now. Extends the owner index entry to the new expiry.
IDEM_COMPLETE = """
if redis.call('HEXISTS', KEYS[1], 'fp') == 0 then redis.call('HSET', KEYS[1], 'fp', '') end
redis.call('HSET', KEYS[1], 'st', 'done', 'resp', ARGV[1])
local ttl = tonumber(ARGV[2])
redis.call('EXPIRE', KEYS[1], ttl)
local ow = redis.call('HGET', KEYS[1], 'ow')
if ow then
  redis.call('ZADD', ow, tonumber(ARGV[3]) + ttl, KEYS[1])
  if redis.call('TTL', ow) < ttl then redis.call('EXPIRE', ow, ttl) end
end
return 1
"""

IDEM_ABORT = """
if redis.call('HGET', KEYS[1], 'st') == 'in_flight' then
  local ow = redis.call('HGET', KEYS[1], 'ow')
  if ow then redis.call('ZREM', ow, KEYS[1]) end
  redis.call('DEL', KEYS[1])
end
return 1
"""

CONSUME_LIMIT = """
local a = tonumber(redis.call('HGET', KEYS[1], 'a') or '0')
local c = tonumber(redis.call('HGET', KEYS[1], 'c') or '0')
local amount = tonumber(ARGV[1])
if ARGV[3] ~= '' and c + 1 > tonumber(ARGV[3]) then return {0, a, c, 'max_uses'} end
if ARGV[2] ~= '' and a + amount > tonumber(ARGV[2]) then return {0, a, c, 'max_amount'} end
a = redis.call('HINCRBY', KEYS[1], 'a', amount)
c = redis.call('HINCRBY', KEYS[1], 'c', 1)
local ttl = tonumber(ARGV[4])
if redis.call('TTL', KEYS[1]) < ttl then redis.call('EXPIRE', KEYS[1], ttl) end
return {1, a, c, ''}
"""

RELEASE_LIMIT = """
if redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
local a = tonumber(redis.call('HGET', KEYS[1], 'a') or '0')
local c = tonumber(redis.call('HGET', KEYS[1], 'c') or '0')
redis.call('HSET', KEYS[1], 'a', math.max(a - tonumber(ARGV[1]), 0), 'c', math.max(c - 1, 0))
return 1
"""
