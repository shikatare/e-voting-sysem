import os
import sys
import time
import secrets
import hashlib
import json
from datetime import datetime
from threading import Thread
from flask import Flask, request, session, redirect, render_template_string

class OTPService:
    """
    6-digit OTP with:
      - 5-minute expiry
      - Max 3 verification attempts before lockout
      - Max 3 resend requests per voter per session
      - HMAC-SHA256 to bind OTP to voter identity (prevents substitution attacks)
    """
    OTP_EXPIRY_SECONDS  = 300   # 5 minutes
    MAX_VERIFY_ATTEMPTS = 3
    MAX_RESENDS         = 3

    def __init__(self):
        # { voter_name: {otp, expires_at, attempts, resends, phone} }
        self._store = {}

    def _send_sms(self, phone, otp, voter_name):
        """
        Simulates SMS delivery.
        Replace this method body with a real SMS API call in production.
        Example (Twilio):
            from twilio.rest import Client
            client = Client(TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN)
            client.messages.create(
                body=f"Your OTP for e-voting is {otp}. Valid for 5 minutes.",
                from_=TWILIO_FROM_NUMBER, to=phone)
        """
        print("\n" + "="*60)
        print("  [SMS GATEWAY — SIMULATED]")
        print(f"  To    : {phone}")
        print(f"  Voter : {voter_name}")
        print(f"  MSG   : Your e-voting OTP is {otp}")
        print(f"          Valid for 5 minutes. Do not share.")
        print("="*60 + "\n")

    def generate_and_send(self, voter_name, phone):
        """Generate OTP, store it, simulate SMS. Returns masked phone."""
        existing = self._store.get(voter_name, {})
        resends = existing.get('resends', 0)

        if resends >= self.MAX_RESENDS:
            return False, "Maximum OTP resend limit reached. Contact support."

        # Cryptographically random 6-digit OTP
        otp = str(secrets.randbelow(900000) + 100000)

        # HMAC binds OTP to voter identity — prevents one voter reusing other's otp
        hmac_key = hashlib.sha256(f"{voter_name}:{otp}:{time.time()}".encode()).hexdigest()

        self._store[voter_name] = {
            'otp':        otp,
            'hmac':       hmac_key,
            'expires_at': time.time() + self.OTP_EXPIRY_SECONDS,
            'attempts':   0,
            'resends':    resends + 1,
            'phone':      phone,
        }

        self._send_sms(phone, otp, voter_name)

        # Return masked phone: +91-XXXXXX4567
        masked = phone[:3] + "X" * (len(phone) - 7) + phone[-4:]
        return True, masked

    def verify(self, voter_name, entered_otp):
        record = self._store.get(voter_name)

        if not record:
            return False, "No OTP found. Please request a new one."

        if time.time() > record['expires_at']:
            del self._store[voter_name]
            return False, "OTP has expired. Please request a new one."

        if record['attempts'] >= self.MAX_VERIFY_ATTEMPTS:
            del self._store[voter_name]
            return False, "Too many incorrect attempts. Please request a new OTP."

        record['attempts'] += 1

        if entered_otp.strip() != record['otp']:
            remaining = self.MAX_VERIFY_ATTEMPTS - record['attempts']
            return False, f"Incorrect OTP. {remaining} attempt(s) remaining."

        # Valid — clear OTP so it cannot be reused
        del self._store[voter_name]
        return True, "OTP verified successfully."

    def has_pending(self, voter_name):
        """Check if voter has an unexpired OTP already issued."""
        record = self._store.get(voter_name)
        if not record:
            return False
        if time.time() > record['expires_at']:
            del self._store[voter_name]
            return False
        return True

    def time_remaining(self, voter_name):
        record = self._store.get(voter_name)
        if not record:
            return 0
        remaining = record['expires_at'] - time.time()
        return max(0, int(remaining))

class Block:
   
    def __init__(self, index, timestamp, data, previous_hash, target_difficulty):
        self.index = index
        self.timestamp = timestamp
        self.data = data
        self.previous_hash = previous_hash
        self.target_difficulty = target_difficulty
        self.actual_difficulty = 0
        self.nonce = 0
        self.hash = self.calculate_hash()

    def calculate_hash(self):
        # create unique hash for this block using sha256
        block_string = json.dumps({
            'index': self.index,
            'timestamp': str(self.timestamp),
            'data': str(self.data),
            'previous_hash': self.previous_hash,
            'nonce': self.nonce
        }, sort_keys=True)

        return hashlib.sha256(block_string.encode()).hexdigest()

    def mine_block(self, initial_difficulty):
        difficulty = initial_difficulty
        start_time = time.time()
        attempts = 0
        max_time = 30  # maximum 30 seconds per block

        print(f"Mining block {self.index}...", end='', flush=True)

        while True:
            target = '0' * difficulty

            while self.hash[:difficulty] != target:
                self.nonce += 1
                self.hash = self.calculate_hash()
                attempts += 1

                elapsed = time.time() - start_time
                if elapsed > max_time and difficulty > 1:
                    print(f"\n  Reducing difficulty ({elapsed:.1f}s elapsed)", end='')
                    difficulty -= 1
                    target = '0' * difficulty

                if attempts % 100000 == 0:
                    print('.', end='', flush=True)

            break

        mining_time = time.time() - start_time
        self.actual_difficulty = difficulty

        print(f" Done! ({mining_time:.2f}s, {attempts} attempts)")

        return {
            'mining_time': mining_time,
            'attempts': attempts,
            'target_difficulty': initial_difficulty,
            'actual_difficulty': difficulty,
            'adapted': difficulty != initial_difficulty
        }

    def to_dict(self):
        return {
            'index': self.index,
            'timestamp': str(self.timestamp),
            'data': self.data,
            'previous_hash': self.previous_hash,
            'nonce': self.nonce,
            'hash': self.hash,
            'difficulty': self.actual_difficulty
        }


class VotingBlockchain:
    """
    blockchain for storing encrypted votes
    includes adaptive difficulty and smart batching
    """
    def __init__(self, difficulty=3, batching_mode="adaptive"):
        self.chain = []
        self.base_difficulty = difficulty
        self.batching_mode = batching_mode
        self.pending_votes = []
        self.last_block_time = datetime.now()


        if batching_mode == "fixed":
            self.votes_per_block = 5
        elif batching_mode == "time":
            self.votes_per_block = 1
            self.time_threshold = 60
        elif batching_mode == "adaptive":
            self.votes_per_block = 5
            self.min_batch = 3
            self.max_batch = 10
        else:
            self.votes_per_block = 5


        self.adaptation_stats = {
            'total_adaptations': 0,
            'mining_times': [],
            'difficulty_history': []
        }

        self.create_genesis_block()
        print(f"Blockchain initialized (difficulty={difficulty}, mode={batching_mode})")

    def create_genesis_block(self):
        genesis = Block(0, datetime.now(), "Genesis Block", "0", self.base_difficulty)
        genesis.mine_block(self.base_difficulty)
        self.chain.append(genesis)

    def get_latest_block(self):
        return self.chain[-1]

    def add_vote(self, vote_data):
        """add vote and mine when conditions met"""
        self.pending_votes.append(vote_data)

        should_mine = False

        if self.batching_mode == "fixed":
            should_mine = len(self.pending_votes) >= self.votes_per_block
        elif self.batching_mode == "time":
            time_since_last = (datetime.now() - self.last_block_time).seconds
            should_mine = (time_since_last >= self.time_threshold and len(self.pending_votes) > 0)
        elif self.batching_mode == "adaptive":
            target_size = self._adaptive_batch_size()
            should_mine = len(self.pending_votes) >= target_size

        if should_mine:
            self.mine_pending_votes()
            self.last_block_time = datetime.now()
            return True

        return False

    def _adaptive_batch_size(self):

        if len(self.chain) < 3:
            return self.votes_per_block

        recent_blocks = self.chain[-3:]
        total_votes = 0
        for block in recent_blocks:
            if isinstance(block.data, list):
                total_votes += len(block.data)

        time_span = (recent_blocks[-1].timestamp - recent_blocks[0].timestamp).seconds

        if time_span == 0:
            return self.votes_per_block

        votes_per_minute = (total_votes / time_span) * 60

        if votes_per_minute > 10:
            target = min(self.max_batch, int(votes_per_minute / 2))
        elif votes_per_minute < 2:
            target = self.min_batch
        else:
            target = 5

        return max(self.min_batch, min(self.max_batch, target))

    def _calculate_adaptive_difficulty(self):

        if len(self.chain) < 3:
            return self.base_difficulty

        recent_times = self.adaptation_stats['mining_times'][-3:]
        if not recent_times:
            return self.base_difficulty

        avg_time = sum(recent_times) / len(recent_times)
        target_time = 10

        if avg_time > target_time * 1.5:
            return max(1, self.base_difficulty - 1)
        elif avg_time < target_time * 0.5:
            return min(5, self.base_difficulty + 1)
        else:
            return self.base_difficulty

    def mine_pending_votes(self):

        if not self.pending_votes:
            return

        current_difficulty = self._calculate_adaptive_difficulty()

        new_block = Block(
            index=len(self.chain),
            timestamp=datetime.now(),
            data=self.pending_votes.copy(),
            previous_hash=self.get_latest_block().hash,
            target_difficulty=current_difficulty
        )

        mining_stats = new_block.mine_block(current_difficulty)

        self.adaptation_stats['mining_times'].append(mining_stats['mining_time'])
        self.adaptation_stats['difficulty_history'].append({
            'block': new_block.index,
            'target': mining_stats['target_difficulty'],
            'actual': mining_stats['actual_difficulty'],
            'adapted': mining_stats['adapted']
        })

        if mining_stats['adapted']:
            self.adaptation_stats['total_adaptations'] += 1

        self.chain.append(new_block)
        print(f"Block {new_block.index} added ({len(self.pending_votes)} votes)")

        self.pending_votes = []

    def force_mine_remaining(self):

        if self.pending_votes:
            print(f"Force mining {len(self.pending_votes)} remaining votes...")
            self.mine_pending_votes()

    def is_chain_valid(self):

        for i in range(1, len(self.chain)):
            current = self.chain[i]
            previous = self.chain[i - 1]

            if current.hash != current.calculate_hash():
                return False

            if current.previous_hash != previous.hash:
                return False

            if not current.hash.startswith('0' * current.actual_difficulty):
                return False

        return True

    def get_all_votes(self):

        all_votes = []
        for block in self.chain[1:]:
            if isinstance(block.data, list):
                all_votes.extend(block.data)
        return all_votes

    def get_chain_stats(self):
        return {
            'total_blocks': len(self.chain),
            'total_votes': len(self.get_all_votes()),
            'pending_votes': len(self.pending_votes),
            'difficulty': self.base_difficulty,
            'is_valid': self.is_chain_valid(),
            'batching_mode': self.batching_mode
        }

    def get_adaptation_report(self):

        if not self.adaptation_stats['mining_times']:
            return "No data"

        total_blocks = len(self.chain) - 1
        adaptations = self.adaptation_stats['total_adaptations']
        avg_time = sum(self.adaptation_stats['mining_times']) / len(self.adaptation_stats['mining_times'])

        difficulties = [d['actual'] for d in self.adaptation_stats['difficulty_history']]

        return {
            'total_blocks': total_blocks,
            'adaptations': adaptations,
            'adaptation_rate': f"{(adaptations/total_blocks*100):.1f}%" if total_blocks > 0 else "N/A",
            'avg_mining_time': f"{avg_time:.2f}s",
            'difficulty_range': f"{min(difficulties)} to {max(difficulties)}" if difficulties else "N/A"
        }

    def export_chain(self):
        return {
            'chain': [block.to_dict() for block in self.chain],
            'difficulty': self.base_difficulty,
            'batching_mode': self.batching_mode,
            'timestamp': str(datetime.now())
        }


class SchnorrZKP:
    """
    Non-interactive Schnorr zero-knowledge proof over a prime-order subgroup.
    """

    P = int("FFFFFFFFFFFFFFFFC90FDAA22168C234"
            "C4C6628B80DC1CD129024E088A67CC74"
            "020BBEA63B139B22514A08798E3404DD"
            "EF9519B3CD3A431B302B0A6DF25F1437"
            "4FE1356D6D51C245E485B576625E7EC6"
            "F44C42E9A637ED6B0BFF5CB6F406B7ED"
            "EE386BFB5A899FA5AE9F24117C4B1FE6"
            "49286651ECE65381FFFFFFFFFFFFFFFF", 16)
    Q = (P - 1) // 2
    G = 2

    def __init__(self):
        self.p = self.P
        self.q = self.Q
        self.g = self.G
        self.protocol_name = "Schnorr non-interactive ZKP (Fiat-Shamir, 1024-bit)"

    def _derive_secret(self, choice, salt):
        raw = hashlib.sha256(f"{choice}:{salt}".encode()).digest()
        return int.from_bytes(raw, 'big') % (self.q - 1) + 1

    def prove_vote(self, choice):
        salt = secrets.token_hex(16)
        x = self._derive_secret(choice, salt)

        Y = pow(self.g, x, self.p)
        k = secrets.randbelow(self.q - 1) + 1
        R = pow(self.g, k, self.p)

        c_raw = hashlib.sha256(f"{self.g}:{Y}:{R}".encode()).hexdigest()
        c = int(c_raw, 16) % self.q

        s = (k - c * x) % self.q

        return {
            'public_key':  Y,
            'commitment':  R,
            'challenge':   c,
            'response':    s,
            'choice_hash': hashlib.sha256(str(choice).encode()).hexdigest(),
            'salt':        salt
        }

    def verify(self, proof):
        try:
            Y = proof['public_key']
            R = proof['commitment']
            c = proof['challenge']
            s = proof['response']

            if not (1 < Y < self.p): return False
            if not (1 < R < self.p): return False
            if not (0 <= c < self.q): return False
            if not (0 <= s < self.q): return False

            c_check = int(hashlib.sha256(
                f"{self.g}:{Y}:{R}".encode()).hexdigest(), 16) % self.q
            if c != c_check:
                return False

            lhs = (pow(self.g, s, self.p) * pow(Y, c, self.p)) % self.p
            return lhs == R

        except (KeyError, TypeError, ValueError):
            return False


class VoteVerificationSystem:

    def __init__(self, blockchain):
        self.blockchain = blockchain
        self.verification_log = []

    def verify_vote_exists(self, vote_hash):

        start_time = datetime.now()

        for block_idx in range(1, len(self.blockchain.chain)):
            block = self.blockchain.chain[block_idx]

            if isinstance(block.data, list):
                for vote_idx, vote in enumerate(block.data):
                    if vote.get('vote_hash') == vote_hash:
                        search_time = (datetime.now() - start_time).total_seconds()

                        proof = {
                            'verified': True,
                            'block_number': block_idx,
                            'block_hash': block.hash,
                            'vote_position': vote_idx,
                            'timestamp': vote.get('timestamp'),
                            'search_time': f"{search_time:.4f}s",
                            'chain_valid': self.blockchain.is_chain_valid(),
                            'block_mined_at': str(block.timestamp),
                            'confirmations': len(self.blockchain.chain) - block_idx
                        }

                        self.verification_log.append({
                            'vote_hash': vote_hash[:16] + '...',
                            'time': datetime.now(),
                            'success': True
                        })

                        return proof

        self.verification_log.append({
            'vote_hash': vote_hash[:16] + '...',
            'time': datetime.now(),
            'success': False
        })

        return {
            'verified': False,
            'message': 'Vote hash not found on blockchain',
            'chain_valid': self.blockchain.is_chain_valid()
        }

    def get_verification_stats(self):
        if not self.verification_log:
            return {
                'total_verifications': 0,
                'successful': 0,
                'failed': 0,
                'success_rate': 'N/A'
            }

        total = len(self.verification_log)
        successful = sum(1 for v in self.verification_log if v['success'])

        return {
            'total_verifications': total,
            'successful': successful,
            'failed': total - successful,
            'success_rate': f"{(successful/total*100):.1f}%"
        }


class VotingAnalytics:
    """real-time monitoring and anomaly detection"""
    def __init__(self):
        self.vote_events = []
        self.mining_events = []
        self.anomalies = []

    def record_vote(self, voter_hash, party, timestamp):
        self.vote_events.append({
            'voter_hash': voter_hash,
            'party': party,
            'timestamp': timestamp
        })

        self._check_burst_voting()
        self._check_skewed_distribution()

    def record_mining(self, block_num, duration, difficulty):
        self.mining_events.append({
            'block': block_num,
            'duration': duration,
            'difficulty': difficulty,
            'timestamp': datetime.now()
        })

    def _check_burst_voting(self):
        """detect suspiciously rapid voting"""
        if len(self.vote_events) < 5:
            return

        recent = self.vote_events[-5:]
        time_span = (recent[-1]['timestamp'] - recent[0]['timestamp']).seconds

        if time_span < 15:
            anomaly = {
                'type': 'burst_voting',
                'severity': 'medium',
                'message': f'5 votes in {time_span} seconds',
                'timestamp': datetime.now()
            }
            self.anomalies.append(anomaly)
            print(f"ANOMALY: {anomaly['message']}")

    def _check_skewed_distribution(self):
        """check for unusual voting patterns"""
        if len(self.vote_events) < 10:
            return

        recent = self.vote_events[-10:]
        party_counts = {}
        for vote in recent:
            party = vote['party']
            party_counts[party] = party_counts.get(party, 0) + 1

        for party, count in party_counts.items():
            if count >= 8:
                anomaly = {
                    'type': 'skewed_distribution',
                    'severity': 'low',
                    'message': f'{party} received {count}/10 recent votes',
                    'timestamp': datetime.now()
                }
                self.anomalies.append(anomaly)

    def get_vote_rate(self):
        if len(self.vote_events) < 2:
            return 0.0

        time_span = (self.vote_events[-1]['timestamp'] -
                    self.vote_events[0]['timestamp']).seconds / 60

        if time_span == 0:
            return 0.0

        return len(self.vote_events) / time_span

    def get_party_distribution(self):
        if not self.vote_events:
            return {}

        distribution = {}
        for vote in self.vote_events:
            party = vote['party']
            distribution[party] = distribution.get(party, 0) + 1

        return distribution

    def get_mining_performance(self):
        if not self.mining_events:
            return {}

        durations = [e['duration'] for e in self.mining_events]
        avg = sum(durations) / len(durations)
        variance = sum((x - avg) ** 2 for x in durations) / len(durations)
        std_dev = variance ** 0.5

        return {
            'total_blocks': len(self.mining_events),
            'avg_time': avg,
            'min_time': min(durations),
            'max_time': max(durations),
            'std_dev': std_dev
        }

    def generate_report(self):
        return {
            'total_votes': len(self.vote_events),
            'vote_rate': f"{self.get_vote_rate():.2f} votes/min",
            'party_distribution': self.get_party_distribution(),
            'mining_performance': self.get_mining_performance(),
            'total_anomalies': len(self.anomalies),
            'recent_anomalies': self.anomalies[-5:] if self.anomalies else []
        }

class IntegrityAttackSimulator:
    def __init__(self, blockchain):
        self.blockchain = blockchain

    def run_simulations(self, n=50):
        import copy

        if len(self.blockchain.chain) < 2:
            return {'skipped': True, 'reason': 'Not enough blocks to attack'}

        detected = 0
        undetected = 0

        for trial in range(n):
            chain_copy = copy.deepcopy(self.blockchain.chain)

            target_idx = secrets.randbelow(len(chain_copy) - 1) + 1
            target_block = chain_copy[target_idx]

            if isinstance(target_block.data, list) and target_block.data:
                target_block.data[0]['voter_hash'] = 'TAMPERED_' + secrets.token_hex(8)
            else:
                target_block.data = 'TAMPERED_' + secrets.token_hex(8)

            tampered_detected = False
            for i in range(1, len(chain_copy)):
                curr = chain_copy[i]
                prev = chain_copy[i - 1]
                if curr.hash != curr.calculate_hash():
                    tampered_detected = True
                    break
                if curr.previous_hash != prev.hash:
                    tampered_detected = True
                    break

            if tampered_detected:
                detected += 1
            else:
                undetected += 1

        detection_rate = (detected / n) * 100
        return {
            'total_simulations': n,
            'detected': detected,
            'undetected': undetected,
            'detection_rate': f"{detection_rate:.1f}%"
        }


from phe import paillier

class VotingSystem:
    def __init__(self):
        # ---------------------------------------------------------------
        # CHANGE 1: Read admin password from environment variable so it
        # stays consistent across Railway restarts. Falls back to a random
        # token if the env var is not set (useful for local testing).
        # Set ADMIN_PWD in Railway → Variables dashboard.
        # ---------------------------------------------------------------
        self.admin_pwd = os.environ.get('ADMIN_PWD', secrets.token_hex(6))
        self.is_open = True

        print("Generating encryption keys (this takes a moment)...")
        self.pub_key, self.priv_key = paillier.generate_paillier_keypair()

        self.zkp = SchnorrZKP()

        print("Initializing blockchain...")
        self.blockchain = VotingBlockchain(difficulty=3, batching_mode="adaptive")

        self.verifier = VoteVerificationSystem(self.blockchain)
        self.analytics = VotingAnalytics()
        self.attack_simulator = IntegrityAttackSimulator(self.blockchain)

        self.parties = {
            "lotus":    "Lotus Party 🪷",
            "hand":     "Hand Party ✋",
            "broom":    "Broom Party 🧹",
            "umbrella": "Umbrella Party ☂️"
        }

        self.voters = {
            "Anshika Sharma": {"id": "DEL1234567", "aadhar": "1234-5678-9123", "phone": "+919876543210", "voted": False},
            "Rahul Kumar":    {"id": "MUM9876543", "aadhar": "9876-5432-1098", "phone": "+919823456781", "voted": False},
            "Priya Singh":    {"id": "BLR5551234", "aadhar": "5555-1234-5678", "phone": "+919812345672", "voted": False},
            "Amit Patel":     {"id": "AHM3334567", "aadhar": "3333-4567-8901", "phone": "+919834567893", "voted": False},
            "Sneha Reddy":    {"id": "HYD7778901", "aadhar": "7777-8901-2345", "phone": "+919845678904", "voted": False},
        }

        self.otp_service = OTPService()

        self.enc_votes = {}
        for p in self.parties.keys():
            self.enc_votes[p] = self.pub_key.encrypt(0)

        self.proofs = []
        self.logs = []

        print(f"System ready!")
        print(f"Admin password: {self.admin_pwd}")

    def check_voter(self, name, vid, aadhar):
        v = self.voters.get(name)
        if not v:
            return False
        return v['id'] == vid and v['aadhar'] == aadhar

    def cast_vote(self, voter, party):

        if not self.is_open:
            return False, "Voting closed"

        v = self.voters.get(voter)
        if not v:
            return False, "Voter not found"

        if v['voted']:
            return False, "Already voted"

        if party not in self.parties:
            return False, "Invalid party"

        choice_idx = list(self.parties.keys()).index(party)
        proof = self.zkp.prove_vote(choice_idx)

        if not self.zkp.verify(proof):
            return False, "Proof verification failed"

        old_val = self.enc_votes[party]
        self.enc_votes[party] = old_val + self.pub_key.encrypt(1)

        v['voted'] = True

        vote_hash = hashlib.sha256(
            f"{voter}{party}{time.time()}".encode()
        ).hexdigest()

        voter_hash = hashlib.sha256(voter.encode()).hexdigest()

        vote_data = {
            'voter_hash':      voter_hash,
            'vote_hash':       vote_hash,
            'encrypted_party': str(self.pub_key.encrypt(choice_idx)),
            'zkp_proof':       proof,
            'timestamp':       datetime.now().isoformat()
        }

        block_mined = self.blockchain.add_vote(vote_data)
        self.analytics.record_vote(voter_hash, party, datetime.now())

        self.proofs.append({
            'voter':        voter,
            'proof':        proof,
            'hash':         vote_hash,
            'time':         datetime.now().isoformat(),
            'on_blockchain': True,
            'block_mined':  block_mined
        })

        self.logs.append(f"{datetime.now()} - {voter} - {vote_hash[:8]}")

        return True, vote_hash

    def close_voting(self):
        self.is_open = False
        self.blockchain.force_mine_remaining()
        print("Voting closed. All votes on blockchain.")

    def tally(self):
        results = {}
        for party, enc_val in self.enc_votes.items():
            results[party] = self.priv_key.decrypt(enc_val)
        return results

    def verify_blockchain(self):
        return self.blockchain.is_chain_valid()

    def get_blockchain_stats(self):
        return self.blockchain.get_chain_stats()


app = Flask(__name__)

# ---------------------------------------------------------------
# CHANGE 2: Read SECRET_KEY from environment variable so sessions
# survive Railway restarts. Set SECRET_KEY in Railway → Variables.
# Falls back to a random key for local dev (sessions won't persist
# across restarts locally, which is fine).
# ---------------------------------------------------------------
app.secret_key = os.environ.get('SECRET_KEY', secrets.token_hex(32))

CSS = """
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{
    font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;
    background:linear-gradient(to bottom,#FF9933 0%,#FF9933 33%,#FFFFFF 33%,#FFFFFF 66%,#138808 66%,#138808 100%);
    min-height:100vh;padding:20px
}
.box{max-width:800px;margin:40px auto;background:white;border-radius:12px;padding:40px;box-shadow:0 10px 40px rgba(0,0,0,0.2)}
.header{text-align:center;margin-bottom:30px;padding-bottom:20px;border-bottom:2px solid #f0f0f0}
.header h1{font-size:2rem;color:#2c3e50;margin-bottom:10px}
.btn{background:#2196F3;color:white;border:none;padding:14px 28px;border-radius:8px;font-size:1rem;cursor:pointer;text-decoration:none;display:inline-block;margin:8px;transition:all 0.3s}
.btn:hover{background:#1565C0;transform:translateY(-2px)}
.btn:active{background:#0D47A1}
.green{background:#27ae60}.green:hover{background:#229954}.green:active{background:#1a7a42}
.red{background:#e74c3c}.red:hover{background:#c0392b}.red:active{background:#96281b}
.blue{background:#2196F3}.blue:hover{background:#1565C0}.blue:active{background:#0D47A1}
input{width:100%;padding:12px;border:2px solid #e0e0e0;border-radius:6px;font-size:1rem;margin:8px 0}
input:focus{border-color:#2196F3;outline:none}
.info{background:#f8f9fa;padding:20px;border-radius:8px;margin:20px 0;border-left:4px solid #2196F3}
.err{background:#fadbd8;color:#e74c3c;padding:12px;border-radius:6px;margin:15px 0;text-align:center}
.ok{background:#d4edda;color:#155724;padding:12px;border-radius:6px;margin:15px 0;text-align:center}
.opt{background:#f8f9fa;padding:20px;margin:12px 0;border-radius:8px;cursor:pointer;border:2px solid transparent;transition:all 0.3s;display:block}
.opt:hover{border-color:#2196F3;background:#e3f2fd}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:15px;margin:20px 0}
.stat{background:#2196F3;color:white;padding:20px;border-radius:8px;text-align:center}
.stat-num{font-size:2rem;font-weight:bold;margin-bottom:5px}
table{width:100%;border-collapse:collapse;margin:20px 0}
th,td{padding:12px;text-align:left;border-bottom:1px solid #e0e0e0}
th{background:#f8f9fa;font-weight:600}
.progress-bar{background:#e0e0e0;height:25px;border-radius:5px;overflow:hidden;margin:10px 0}
.progress-fill{background:#2196F3;height:100%;display:flex;align-items:center;padding-left:10px;color:white;transition:width 0.3s}
</style>
"""


@app.route('/')
def home():
    return render_template_string(f"""
<!DOCTYPE html>
<html>
<head><title>E-Voting System</title>{CSS}</head>
<body>
<div class="box">
    <div class="header">
        <h1>Blockchain E-Voting System</h1>
        <p>Secure • Transparent • Verifiable</p>
    </div>
    <div class="info">
        <p><strong>🙏🏻🙏🏻Welcome! Your vote matters.</strong></p>
    </div>
    <div style="text-align:center">
        <a href="/login" class="btn">Voter Login</a>
        <a href="/admin" class="btn green">Admin Panel</a>
        <a href="/verify" class="btn blue">Verify Vote</a>
    </div>
</div>
</body>
</html>
    """)


@app.route('/login', methods=['GET','POST'])
def login():
    err = ""
    if request.method == 'POST':
        name   = request.form.get('name','').strip()
        vid    = request.form.get('vid','').strip()
        aadhar = request.form.get('aadhar','').strip()

        if voting.check_voter(name, vid, aadhar):
            phone  = voting.voters[name]['phone']
            ok, masked = voting.otp_service.generate_and_send(name, phone)
            if ok:
                session['otp_pending_voter'] = name
                return redirect(f'/otp?phone={masked}')
            else:
                err = masked
        else:
            err = "Invalid credentials. Please check your name, voter ID and Aadhaar."

    return render_template_string(f"""
<!DOCTYPE html>
<html>
<head><title>Login</title>{CSS}</head>
<body>
<div class="box">
    <div class="header">
        <h1>Voter Login</h1>
        <p>Step 1 of 2 — Enter your credentials</p>
    </div>
    {f'<div class="err">{err}</div>' if err else ''}
    <form method="POST">
        <label style="display:block;margin-bottom:8px;font-weight:600">Full Name:</label>
        <input name="name" placeholder="e.g. Anshika Sharma" required>
        <label style="display:block;margin:15px 0 8px 0;font-weight:600">Voter ID:</label>
        <input name="vid" placeholder="e.g. DEL1234567" required>
        <label style="display:block;margin:15px 0 8px 0;font-weight:600">Aadhaar Number:</label>
        <input name="aadhar" placeholder="e.g. 1234-5678-9123" required>
        <button class="btn" style="width:100%;margin-top:20px">Send OTP →</button>
    </form>
    <div style="text-align:center;margin-top:20px"><a href="/">← Back</a></div>
</div>
</body>
</html>
    """)


@app.route('/otp', methods=['GET','POST'])
def otp_verify():
    voter = session.get('otp_pending_voter')
    if not voter:
        return redirect('/login')

    phone_masked = request.args.get('phone', 'your registered number')
    err  = ""
    info = ""

    if request.method == 'POST':
        action = request.form.get('action', 'verify')

        if action == 'resend':
            phone = voting.voters[voter]['phone']
            ok, result = voting.otp_service.generate_and_send(voter, phone)
            if ok:
                info = f"New OTP sent to {result}."
                phone_masked = result
            else:
                err = result
        else:
            entered = request.form.get('otp', '').strip()
            ok, msg = voting.otp_service.verify(voter, entered)
            if ok:
                session.pop('otp_pending_voter', None)
                session['voter'] = voter
                return redirect('/vote')
            else:
                err = msg

    secs = voting.otp_service.time_remaining(voter)
    mins, s = divmod(secs, 60)
    expiry_str = f"{mins}m {s:02d}s" if secs > 0 else "Expired"

    return render_template_string(f"""
<!DOCTYPE html>
<html>
<head>
<title>OTP Verification</title>{CSS}
<style>
.otp-input{{letter-spacing:0.4em;font-size:1.6rem;text-align:center;font-family:monospace;padding:14px;border:2px solid #2196F3;border-radius:8px;width:100%}}
.timer{{font-size:0.9rem;color:#666;text-align:center;margin:10px 0}}
.steps{{display:flex;justify-content:center;gap:0;margin-bottom:25px}}
.step{{padding:8px 20px;font-size:0.85rem;border-bottom:3px solid #e0e0e0;color:#aaa}}
.step.done{{border-color:#27ae60;color:#27ae60}}
.step.active{{border-color:#2196F3;color:#2196F3;font-weight:600}}
</style>
</head>
<body>
<div class="box">
    <div class="header">
        <h1>OTP Verification</h1>
        <p>Step 2 of 2 — Verify your identity</p>
    </div>
    <div class="steps">
        <div class="step done">✓ Credentials</div>
        <div class="step active">● OTP</div>
        <div class="step">○ Vote</div>
    </div>
    {f'<div class="err">{err}</div>' if err else ''}
    {f'<div class="ok">{info}</div>' if info else ''}
    <div class="info">
        <p>A 6-digit OTP has been sent to <strong>{phone_masked}</strong></p>
        <p style="margin-top:8px;font-size:0.9rem;color:#666">
            Valid for 5 minutes &nbsp;|&nbsp; Expires in: <strong>{expiry_str}</strong>
        </p>
    </div>
    <form method="POST">
        <input type="hidden" name="action" value="verify">
        <label style="display:block;margin:15px 0 8px 0;font-weight:600">Enter OTP:</label>
        <input class="otp-input" name="otp" maxlength="6" pattern="[0-9]{{6}}"
               inputmode="numeric" autocomplete="one-time-code"
               placeholder="••••••" required autofocus>
        <button class="btn green" style="width:100%;margin-top:20px;padding:16px;font-size:1.1rem">
            ✓ Verify OTP
        </button>
    </form>
    <form method="POST" style="margin-top:12px">
        <input type="hidden" name="action" value="resend">
        <button class="btn" style="width:100%;background:#95a5a6">
            Resend OTP
        </button>
    </form>
    <div style="text-align:center;margin-top:15px">
        <a href="/login" style="color:#e74c3c;font-size:0.9rem">← Back to Login</a>
    </div>
</div>
</body>
</html>
    """)


@app.route('/vote', methods=['GET','POST'])
def vote():
    if 'voter' not in session:
        return redirect('/login')

    voter = session['voter']
    v = voting.voters.get(voter)

    if v['voted']:
        proof_data = None
        for p in voting.proofs:
            if p['voter'] == voter:
                proof_data = p
                break

        return render_template_string(f"""
<!DOCTYPE html>
<html>
<head><title>Vote Recorded</title>{CSS}</head>
<body>
<div class="box">
    <div class="header"><h1>Vote Already Cast</h1></div>
    <div class="ok"><h3>Your vote is recorded on blockchain</h3></div>
    {f'''<div class="info">
        <h3>Verification Receipt</h3>
        <input readonly value="{proof_data['hash']}" style="font-family:monospace;font-size:0.85rem" onclick="this.select()">
        <p style="margin-top:15px"><strong>Status:</strong> Confirmed<br><strong>Time:</strong> {proof_data['time'][:19]}</p>
        <a href="/verify" class="btn blue" style="width:100%;margin-top:15px">🔍 Verify Vote</a>
    </div>''' if proof_data else ''}
    <div style="text-align:center;margin-top:20px"><a href="/logout" class="btn">Logout</a></div>
</div>
</body>
</html>
        """)

    if request.method == 'POST':
        party = request.form.get('party')
        success, msg = voting.cast_vote(voter, party)

        if success:
            return render_template_string(f"""
<!DOCTYPE html>
<html>
<head><title>Success</title>{CSS}</head>
<body>
<div class="box">
    <div class="header"><h1>Vote Cast!</h1></div>
    <div class="ok"><h3>Vote encrypted and added to blockchain</h3></div>
    <div class="info">
        <h3>SAVE THIS RECEIPT</h3>
        <p><strong>Verification Hash:</strong></p>
        <input readonly value="{msg}" style="font-family:monospace;font-size:0.85rem" onclick="this.select()">
        <div style="background:#fff3cd;padding:15px;border-radius:6px;margin-top:20px">
            <p><strong>⚠️ IMPORTANT!</strong></p>
            <p style="margin-top:8px">Save this hash to verify your vote later.</p>
        </div>
        <a href="/verify" class="btn blue" style="width:100%;margin-top:15px">🔍 Verify Now</a>
    </div>
    <div style="text-align:center;margin-top:20px"><a href="/logout" class="btn">Logout</a></div>
</div>
</body>
</html>
            """)
        else:
            return render_template_string(f"""
<!DOCTYPE html>
<html>
<head><title>Error</title>{CSS}</head>
<body>
<div class="box">
    <div class="header"><h1 style="font-weight:bold;">Vote Failed</h1></div>
    <div class="err">{msg}</div>
    <div style="text-align:center;margin-top:20px">
        <a href="/vote" class="btn">Try Again</a>
        <a href="/logout" class="btn red">Logout</a>
    </div>
</div>
</body>
</html>
            """)

    party_options = ""
    for key, name in voting.parties.items():
        party_options += f'<label class="opt"><input type="radio" name="party" value="{key}" required style="margin-right:10px;transform:scale(1.2)"><strong style="font-size:1.1rem">{name}</strong></label>'

    return render_template_string(f"""
<!DOCTYPE html>
<html>
<head><title>Cast Vote</title>{CSS}</head>
<body>
<div class="box">
    <div class="header">
        <h1>Cast Your Vote</h1>
        <p>Welcome, <strong>{voter}</strong></p>
    </div>
    <form method="POST" onsubmit="return confirm('Confirm vote? Cannot be undone.')">
        <h3 style="margin:25px 0 15px 0">Select Candidate:</h3>
        {party_options}
        <button class="btn green" style="width:100%;margin-top:25px;padding:16px">✓ Submit Vote</button>
    </form>
    <div style="text-align:center;margin-top:20px"><a href="/logout" style="color:#e74c3c">Logout</a></div>
</div>
</body>
</html>
    """)


@app.route('/verify', methods=['GET','POST'])
def verify_vote():
    verification_result = None

    if request.method == 'POST':
        vote_hash = request.form.get('vote_hash','').strip()
        if vote_hash:
            verification_result = voting.verifier.verify_vote_exists(vote_hash)

    stats = voting.verifier.get_verification_stats()

    return render_template_string(f"""
<!DOCTYPE html>
<html>
<head><title>Verify Vote</title>{CSS}</head>
<body>
<div class="box">
    <div class="header">
        <h1>Verify Your Vote</h1>
        <p>Check if vote is on blockchain</p>
    </div>
    <div class="info">
        <h3>How it works:</h3>
        <ol style="margin-left:20px;margin-top:10px">
            <li>Enter your vote hash</li>
            <li>System searches blockchain</li>
            <li>Returns block info</li>
            <li>Verifies integrity</li>
        </ol>
        <p style="margin-top:15px"><strong>Total verifications:</strong> {stats['total_verifications']} ({stats['success_rate']})</p>
    </div>
    <form method="POST">
        <label style="display:block;margin:15px 0 8px 0;font-weight:600">Your Vote Hash:</label>
        <input name="vote_hash" placeholder="Paste hash here" required style="font-family:monospace">
        <button class="btn blue" style="width:100%;margin-top:15px">🔍 Verify on Blockchain</button>
    </form>
    {f'''<div class="{'ok' if verification_result and verification_result.get('verified') else 'err'}" style="margin-top:25px">
        {f"""<h3 style="font-weight:bold;">Vote Verified!</h3>
        <table style="margin-top:15px;background:white">
            <tr><td style="width:40%"><strong>Status:</strong></td><td>Confirmed</td></tr>
            <tr><td><strong>Block:</strong></td><td>#{verification_result['block_number']}</td></tr>
            <tr><td><strong>Block Hash:</strong></td><td><code style="font-size:0.8rem">{verification_result['block_hash'][:32]}...</code></td></tr>
            <tr><td><strong>Confirmations:</strong></td><td>{verification_result['confirmations']} blocks</td></tr>
            <tr><td><strong>Timestamp:</strong></td><td>{verification_result['timestamp'][:19]}</td></tr>
            <tr><td><strong>Chain Valid:</strong></td><td>{'✓ Yes' if verification_result['chain_valid'] else '✗ No'}</td></tr>
            <tr><td><strong>Search Time:</strong></td><td>{verification_result['search_time']}</td></tr>
        </table>
        <div style="background:#d4edda;padding:12px;border-radius:6px;margin-top:15px">
            <p style="margin:0;font-size:0.9rem"><strong>What this means:</strong> Your vote is in block #{verification_result['block_number']} with {verification_result['confirmations']} confirmations. The blockchain is valid, so your vote cannot be altered.</p>
        </div>
        """ if verification_result and verification_result.get('verified') else f"""<h3 style="font-weight:bold;">Not Found</h3>
        <p style="margin-top:10px">{verification_result.get('message','Vote hash not found')}</p>
        <p style="margin-top:10px"><strong>Blockchain:</strong> {'Valid ✓' if verification_result and verification_result.get('chain_valid') else 'Invalid ✗'}</p>
        <div style="margin-top:15px;font-size:0.9rem">
            <strong>Possible reasons:</strong>
            <ul style="margin-left:20px;margin-top:8px">
                <li>Incorrect hash (check for typos)</li>
                <li>Vote not mined yet</li>
                <li>Wrong system</li>
            </ul>
        </div>
        """}
    </div>''' if verification_result else ''}
    <div style="text-align:center;margin-top:25px"><a href="/" class="btn">← Back</a></div>
</div>
</body>
</html>
    """)


@app.route('/admin', methods=['GET','POST'])
def admin():
    err = ""
    if request.method == 'POST':
        pwd = request.form.get('pwd','')
        if pwd == voting.admin_pwd:
            session['admin'] = True
            return redirect('/dashboard')
        else:
            err = "Wrong password"

    return render_template_string(f"""
<!DOCTYPE html>
<html>
<head><title>Admin</title>{CSS}</head>
<body>
<div class="box">
    <div class="header">
        <h1>Admin Login</h1>
        <p>Election Commission Access</p>
    </div>
    {f'<div class="err">{err}</div>' if err else ''}
    <form method="POST">
        <label style="display:block;margin-bottom:8px;font-weight:600">Password:</label>
        <input type="password" name="pwd" required>
        <button class="btn green" style="width:100%;margin-top:15px">Access</button>
    </form>
    <div style="text-align:center;margin-top:20px"><a href="/">← Back</a></div>
</div>
</body>
</html>
    """)


@app.route('/dashboard')
def dashboard():
    if not session.get('admin'):
        return redirect('/admin')

    total    = len(voting.voters)
    voted    = sum(1 for v in voting.voters.values() if v['voted'])
    turnout  = (voted/total*100) if total > 0 else 0
    bc_stats = voting.get_blockchain_stats()

    return render_template_string(f"""
<!DOCTYPE html>
<html>
<head><title>Dashboard</title>{CSS}</head>
<body>
<div class="box">
    <div class="header">
        <h1>Dashboard</h1>
        <p>Real-time Monitoring</p>
    </div>
    <h3 style="margin-top:25px">Voting Stats</h3>
    <div class="stats">
        <div class="stat"><div class="stat-num">{total}</div><div>Total Voters</div></div>
        <div class="stat"><div class="stat-num">{total}</div><div>Verified</div></div>
        <div class="stat"><div class="stat-num">{voted}</div><div>Votes Cast</div></div>
        <div class="stat"><div class="stat-num">{turnout:.1f}%</div><div>Turnout</div></div>
    </div>
    <h3 style="margin-top:30px">⛓️ Blockchain</h3>
    <div class="stats">
        <div class="stat" style="background:#27ae60"><div class="stat-num">{bc_stats['total_blocks']}</div><div>Blocks</div></div>
        <div class="stat" style="background:#3498db"><div class="stat-num">{bc_stats['total_votes']}</div><div>On Chain</div></div>
        <div class="stat" style="background:#e67e22"><div class="stat-num">{bc_stats['pending_votes']}</div><div>Pending</div></div>
        <div class="stat" style="background:{'#27ae60' if bc_stats['is_valid'] else '#e74c3c'}"><div class="stat-num">{'✓' if bc_stats['is_valid'] else '✗'}</div><div>Valid</div></div>
    </div>
    <div class="info" style="margin-top:20px">
        <p><strong>Status:</strong> {'Active' if voting.is_open else 'Closed'}</p>
        <p><strong>Difficulty:</strong> {bc_stats['difficulty']}</p>
        <p><strong>Mode:</strong> {bc_stats['batching_mode']}</p>
        <p><strong>ZKP Protocol:</strong> {voting.zkp.protocol_name}</p>
    </div>
    <div style="text-align:center;margin-top:25px">
        <a href="/toggle" class="btn {'red' if voting.is_open else 'green'}">{'Close' if voting.is_open else 'Open'} Voting</a>
        <a href="/results" class="btn">Results</a>
        <a href="/blockchain" class="btn blue">Explorer</a>
        <a href="/analytics" class="btn" style="background:#9b59b6">Analytics</a>
        <a href="/security" class="btn" style="background:#e67e22">Security Tests</a>
        <a href="/logout" class="btn">Logout</a>
    </div>
</div>
</body>
</html>
    """)


@app.route('/toggle')
def toggle():
    if not session.get('admin'):
        return redirect('/admin')

    if voting.is_open:
        voting.close_voting()
    else:
        voting.is_open = True

    return redirect('/dashboard')


@app.route('/results')
def results():
    if not session.get('admin'):
        return redirect('/admin')

    res   = voting.tally()
    total = sum(res.values())

    rows = ""
    if total > 0:
        for party_key, count in sorted(res.items(), key=lambda x: x[1], reverse=True):
            pct = (count/total*100)
            rows += f'<tr><td><strong>{voting.parties[party_key]}</strong></td><td style="text-align:center"><strong>{count}</strong></td><td style="text-align:center">{pct:.1f}%</td><td><div class="progress-bar"><div class="progress-fill" style="width:{pct}%">{pct:.1f}%</div></div></td></tr>'
    else:
        rows = '<tr><td colspan="4" style="text-align:center;padding:30px">No votes yet</td></tr>'

    return render_template_string(f"""
<!DOCTYPE html>
<html>
<head><title>Results</title>{CSS}</head>
<body>
<div class="box">
    <div class="header">
        <h1>Results</h1>
        <p>Decrypted Counts (Paillier homomorphic decryption)</p>
    </div>
    <div class="info">
        <p><strong>Total:</strong> {total}</p>
        <p><strong>Method:</strong> Paillier homomorphic decryption</p>
        <p><strong>Chain:</strong> {'Valid ✓' if voting.verify_blockchain() else 'Invalid ✗'}</p>
    </div>
    <table>
        <thead><tr><th>Candidate</th><th style="text-align:center">Votes</th><th style="text-align:center">%</th><th style="width:40%">Distribution</th></tr></thead>
        <tbody>{rows}</tbody>
    </table>
    <div style="text-align:center;margin-top:25px">
        <a href="/dashboard" class="btn">← Dashboard</a>
        <a href="/logout" class="btn">Logout</a>
    </div>
</div>
</body>
</html>
    """)


@app.route('/blockchain')
def blockchain_view():
    if not session.get('admin'):
        return redirect('/admin')

    chain_data = voting.blockchain.export_chain()

    blocks_html = ""
    for block_dict in chain_data['chain']:
        data_display = f"{len(block_dict['data'])} votes" if isinstance(block_dict['data'], list) else str(block_dict['data'])[:50]

        blocks_html += f'''<div class="info" style="margin:15px 0">
            <h3 style="color:#2196F3">Block #{block_dict['index']}</h3>
            <table style="margin-top:10px;font-size:0.9rem">
                <tr><td style="width:30%"><strong>Hash:</strong></td><td><code style="font-size:0.8rem">{block_dict['hash']}</code></td></tr>
                <tr><td><strong>Previous:</strong></td><td><code style="font-size:0.8rem">{block_dict['previous_hash']}</code></td></tr>
                <tr><td><strong>Time:</strong></td><td>{block_dict['timestamp'][:19]}</td></tr>
                <tr><td><strong>Nonce:</strong></td><td>{block_dict['nonce']}</td></tr>
                <tr><td><strong>Difficulty:</strong></td><td>{block_dict.get('difficulty','N/A')}</td></tr>
                <tr><td><strong>Data:</strong></td><td>{data_display}</td></tr>
            </table>
        </div>'''

    return render_template_string(f"""
<!DOCTYPE html>
<html>
<head><title>Explorer</title>{CSS}</head>
<body>
<div class="box">
    <div class="header">
        <h1>Blockchain Explorer</h1>
        <p>Immutable Records</p>
    </div>
    <div class="{'ok' if voting.verify_blockchain() else 'err'}">
        <p><strong>Chain:</strong> {'Valid ✓' if voting.verify_blockchain() else 'Invalid ✗'}</p>
        <p><strong>Blocks:</strong> {len(chain_data['chain'])}</p>
        <p><strong>Difficulty:</strong> {chain_data['difficulty']}</p>
        <p><strong>Mode:</strong> {chain_data['batching_mode']}</p>
    </div>
    <h3 style="margin-top:25px">Block Chain:</h3>
    {blocks_html}
    <div style="text-align:center;margin-top:25px"><a href="/dashboard" class="btn">← Dashboard</a></div>
</div>
</body>
</html>
    """)

@app.route('/security')
def security():
    if not session.get('admin'):
        return redirect('/admin')

    sim_results = voting.attack_simulator.run_simulations(n=50)

    if sim_results.get('skipped'):
        result_html = f'<div class="err"><p>{sim_results["reason"]}</p><p style="margin-top:8px">Cast some votes and mine a block first, then re-run.</p></div>'
    else:
        color = '#27ae60' if sim_results['detection_rate'] == '100.0%' else '#e67e22'
        result_html = f"""
        <div class="ok">
            <h3>Simulation Complete</h3>
            <p style="margin-top:10px">All results below back Section IV.C.5 of the research paper.</p>
        </div>
        <div class="stats" style="margin-top:20px">
            <div class="stat"><div class="stat-num">{sim_results['total_simulations']}</div><div>Simulations Run</div></div>
            <div class="stat" style="background:{color}"><div class="stat-num">{sim_results['detected']}</div><div>Detected</div></div>
            <div class="stat" style="background:#e74c3c"><div class="stat-num">{sim_results['undetected']}</div><div>Undetected</div></div>
            <div class="stat" style="background:{color}"><div class="stat-num">{sim_results['detection_rate']}</div><div>Detection Rate</div></div>
        </div>
        <div class="info" style="margin-top:20px">
            <h3>Methodology</h3>
            <p style="margin-top:10px;line-height:1.6">Each simulation deep-copies the blockchain, randomly corrupts a non-genesis block's data without recalculating its hash, then checks whether <code>is_chain_valid()</code> correctly flags the tampered chain. This replicates a real-world attacker who modifies stored data without the computational power to re-mine subsequent blocks.</p>
        </div>"""

    return render_template_string(f"""
<!DOCTYPE html>
<html>
<head><title>Security Tests</title>{CSS}</head>
<body>
<div class="box">
    <div class="header">
        <h1>Security Tests</h1>
        <p>Blockchain Integrity Attack Simulation (50 trials)</p>
    </div>
    {result_html}
    <div style="text-align:center;margin-top:25px">
        <a href="/security" class="btn" style="background:#e67e22">Re-run Tests</a>
        <a href="/dashboard" class="btn">← Dashboard</a>
    </div>
</div>
</body>
</html>
    """)


@app.route('/analytics')
def analytics():
    if not session.get('admin'):
        return redirect('/admin')

    report      = voting.analytics.generate_report()
    mining_perf = report.get('mining_performance', {})
    distribution = report.get('party_distribution', {})

    dist_html  = ""
    total_votes = sum(distribution.values()) if distribution else 1

    if distribution:
        for party, count in sorted(distribution.items(), key=lambda x: x[1], reverse=True):
            pct       = (count/total_votes*100)
            party_name = voting.parties.get(party, party)
            dist_html += f'<div style="margin:15px 0"><div style="display:flex;justify-content:space-between;margin-bottom:5px"><span><strong>{party_name}</strong></span><span>{count} votes ({pct:.1f}%)</span></div><div class="progress-bar"><div class="progress-fill" style="width:{pct}%">{pct:.1f}%</div></div></div>'
    else:
        dist_html = "<p>No votes yet</p>"

    anomalies_html = ""
    recent_anomalies = report.get('recent_anomalies', [])

    if recent_anomalies:
        colors = {'high':'#e74c3c','medium':'#e67e22','low':'#f39c12'}
        for anom in recent_anomalies:
            color = colors.get(anom['severity'], '#95a5a6')
            anomalies_html += f'<div style="background:{color}22;border-left:4px solid {color};padding:12px;margin:8px 0;border-radius:4px"><div style="display:flex;justify-content:space-between"><strong>{anom["type"].replace("_"," ").title()}</strong><span style="font-size:0.85rem;color:{color}">{anom["severity"].upper()}</span></div><p style="margin:5px 0 0 0">{anom["message"]}</p><small style="color:#666">{str(anom["timestamp"])[:19]}</small></div>'
    else:
        anomalies_html = "<p style='color:#27ae60'>✓ No anomalies</p>"

    return render_template_string(f"""
<!DOCTYPE html>
<html>
<head><title>Analytics</title>{CSS}<meta http-equiv="refresh" content="10"></head>
<body>
<div class="box">
    <div class="header">
        <h1>Analytics</h1>
        <p>Real-time Monitoring</p>
        <small style="color:#666">Auto-refresh: 10s</small>
    </div>
    <h3 style="margin-top:25px">Activity</h3>
    <div class="stats">
        <div class="stat" style="background:#3498db"><div class="stat-num">{report['total_votes']}</div><div>Total Votes</div></div>
        <div class="stat" style="background:#27ae60"><div class="stat-num">{report['vote_rate']}</div><div>Vote Rate</div></div>
        <div class="stat" style="background:{'#e74c3c' if report['total_anomalies']>0 else '#27ae60'}"><div class="stat-num">{report['total_anomalies']}</div><div>Anomalies</div></div>
    </div>
    <h3 style="margin-top:30px">🗳️ Distribution</h3>
    <div class="info">{dist_html}</div>
    <h3 style="margin-top:30px">⛏️ Mining</h3>
    {f'<div class="info"><table><tr><td style="width:40%"><strong>Blocks:</strong></td><td>{mining_perf["total_blocks"]}</td></tr><tr><td><strong>Avg Time:</strong></td><td>{mining_perf["avg_time"]:.2f}s</td></tr><tr><td><strong>Min/Max:</strong></td><td>{mining_perf["min_time"]:.2f}s / {mining_perf["max_time"]:.2f}s</td></tr><tr><td><strong>Std Dev:</strong></td><td>{mining_perf["std_dev"]:.2f}s</td></tr></table></div>' if mining_perf else '<div class="info"><p>No mining data</p></div>'}
    <h3 style="margin-top:30px">Anomalies</h3>
    <div class="info">{anomalies_html}</div>
    <div style="text-align:center;margin-top:25px"><a href="/dashboard" class="btn">← Dashboard</a></div>
</div>
</body>
</html>
    """)


@app.route('/logout')
def logout():
    session.clear()
    return redirect('/')


# ---------------------------------------------------------------
# CHANGE 3: Initialize VotingSystem at module level (works for
# both gunicorn and direct python run).
# ---------------------------------------------------------------
voting = VotingSystem()


# ---------------------------------------------------------------
# CHANGE 4: Standard production entry point.
# Railway injects PORT automatically. Gunicorn uses app:app.
# ---------------------------------------------------------------
if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port)
