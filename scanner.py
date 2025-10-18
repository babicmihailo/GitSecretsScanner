import argparse
import json
import math
import os
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

from dotenv import load_dotenv
from google import genai

load_dotenv()
client = genai.Client(api_key=os.getenv('GEMINI_API_KEY'))


class GitSecretsScanner:
    """Main scanner class for detecting secrets in Git repositories"""

    HEURISTIC_PATTERNS = [
        # AI & ML API Keys
        (r'sk-[A-Za-z0-9\-_]{20,}', 'OpenAI API Key'),
        (r'hf_[A-Za-z0-9]{20,}', 'Hugging Face Token'),
        (r'sk-ant-api03-[A-Za-z0-9\-_]{40,}', 'Anthropic API Key'),
        (r'cohere-[A-Za-z0-9\-_]{20,}', 'Cohere API Key'),

        # Cloud Providers & Services
        (r'AKIA[0-9A-Z]{16}', 'AWS Access Key ID'),
        (r'(?i)(aws_access_key_id|aws_secret_access_key)[\s:=]+["\']?([A-Za-z0-9/+=]{20,})["\']?', 'AWS Credential'),
        (r'AIza[0-9A-Za-z\-_]{35}', 'Google API Key'),
        (r'ya29\.[0-9A-Za-z\-_]+', 'Google OAuth Token'),
        (r'eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+', 'JWT Token'),

        # Generic Secrets & Passwords
        (r'(?i)(api[_-]?key|apikey)[\s:=]+["\']?([A-Za-z0-9_\-]{20,})["\']?', 'API Key'),
        (r'(?i)(secret[_-]?key|secretkey)[\s:=]+["\']?([A-Za-z0-9_\-]{20,})["\']?', 'Secret Key'),
        (r'(?i)(password|passwd|pwd)[\s:=]+["\']?([^\s"\']{8,})["\']?', 'Password'),
        (r'(?i)(bearer|token)[\s:=]+["\']?([A-Za-z0-9_\-\.]{20,})["\']?', 'Token'),

        # Service Tokens
        (r'gh[ps]_[A-Za-z0-9]{36}', 'GitHub Token'),
        (r'gho_[A-Za-z0-9]{36}', 'GitHub OAuth Token'),
        (r'glpat-[A-Za-z0-9\-_]{20}', 'GitLab Personal Access Token'),
        (r'xox[baprs]-[A-Za-z0-9\-]{10,}', 'Slack Token'),
        (r'(?i)smtp[_-]?password[\s:=]+["\']?([^\s"\']{8,})["\']?', 'SMTP Password'),

        # Database Connection Strings
        (r'mongodb(\+srv)?://[^\s\'"]+', 'MongoDB Connection'),
        (r'postgres(ql)?://[^\s\'"]+', 'PostgreSQL Connection'),
        (r'mysql://[^\s\'"]+', 'MySQL Connection'),
        (r'redis://[^\s\'"]+', 'Redis Connection'),

        # Private Keys & Certificates
        (r'-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----', 'Private Key'),
        (r'-----BEGIN CERTIFICATE-----', 'Certificate'),
    ]

    def __init__(self, repo_path: str, n_commits: int, branch: str = None, model_name: str = "gemini-2.5-flash",
                 batch_size: int = 3):
        self.repo_path = Path(repo_path).resolve()
        self.repo_source = repo_path
        self.n_commits = n_commits
        self.branch = branch
        self.batch_size = batch_size
        self.model_name = model_name
        self.is_temp_clone = False
        self.temp_dir = None

    def __enter__(self):
        """Context manager entry"""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit - cleanup temporary directories"""
        if self.is_temp_clone and self.temp_dir:
            shutil.rmtree(self.temp_dir, ignore_errors=True)

    def setup_repository(self, repo_input: str):
        """Clone repository if URL provided, or use local path"""
        self.repo_source = repo_input
        if repo_input.startswith(('http://', 'https://', 'git@')):
            self.temp_dir = tempfile.mkdtemp(prefix='git_secrets_')
            self.is_temp_clone = True

            clone_cmd = ['git', 'clone', '--depth', str(self.n_commits + 10)]
            if self.branch:
                clone_cmd.extend(['--branch', self.branch])
            clone_cmd.extend([repo_input, self.temp_dir])

            result = subprocess.run(
                clone_cmd,
                capture_output=True, text=True, encoding='utf-8', errors='ignore'
            )
            if result.returncode != 0:
                raise Exception(f"Failed to clone: {result.stderr}")

            self.repo_path = Path(self.temp_dir)
        else:
            self.repo_path = Path(repo_input).resolve()

        if not (self.repo_path / '.git').exists():
            raise Exception(f"Not a Git repository: {self.repo_path}")

        if not repo_input.startswith(('http://', 'https://', 'git@')) and self.branch:
            self.verify_and_switch_branch()

    def verify_and_switch_branch(self):
        """Verify the specified branch exists and switch to it for local repos (only when branch is specified)"""
        try:
            result = subprocess.run(
                ['git', '-C', str(self.repo_path), 'show-ref', '--verify', f'refs/heads/{self.branch}'],
                capture_output=True, text=True, encoding='utf-8', errors='ignore'
            )

            if result.returncode != 0:
                raise Exception(f"Branch '{self.branch}' does not exist in local repository")

            result = subprocess.run(
                ['git', '-C', str(self.repo_path), 'checkout', self.branch],
                capture_output=True, text=True, encoding='utf-8', errors='ignore', check=True
            )

            if result.returncode != 0:
                raise Exception(f"Failed to switch to '{self.branch}' branch")

            print(f"Switched to branch: {self.branch}")

        except subprocess.CalledProcessError as e:
            raise Exception(f"Failed to switch to branch '{self.branch}': {e.stderr}")

    def get_commits(self):
        """Get last N commits - only specify branch if explicitly provided"""
        git_log_cmd = ['git', '-C', str(self.repo_path), 'log', f'-{self.n_commits}',
                       '--pretty=format:%H|%an|%ae|%ad|%s', '--date=iso']

        if self.branch:
            git_log_cmd.append(self.branch)

        result = subprocess.run(
            git_log_cmd,
            capture_output=True, text=True, encoding='utf-8', errors='ignore', check=True
        )

        commits = []
        for line in result.stdout.strip().split('\n'):
            if line:
                parts = line.split('|', 4)
                if len(parts) == 5:
                    hash_, author, email, date, subject = parts
                    commits.append({
                        'hash': hash_, 'author': author, 'email': email,
                        'date': date, 'subject': subject
                    })
        return commits

    def get_diff(self, commit_hash: str):
        """Get commit diff"""
        result = subprocess.run(
            ['git', '-C', str(self.repo_path), 'show', commit_hash, '--no-color'],
            capture_output=True, text=True, encoding='utf-8', errors='ignore', check=True
        )
        return result.stdout

    def shannon_entropy(self, data: str):
        """Calculate Shannon entropy"""
        if not data:
            return 0.0
        entropy = 0.0
        for count in Counter(data).values():
            p = count / len(data)
            entropy -= p * math.log2(p)
        return entropy

    def find_suspicious(self, diff: str):
        """Find suspicious patterns using heuristics and entropy"""
        heuristics = []
        entropy_findings = []

        lines = diff.split('\n')
        added_lines = []

        for i, line in enumerate(lines):
            if line.startswith('+') and not line.startswith('+++'):
                added_lines.append(line[1:])

        # Check heuristic patterns
        for line in added_lines:
            for pattern, secret_type in self.HEURISTIC_PATTERNS:
                for match in re.finditer(pattern, line):
                    heuristics.append({'type': secret_type, 'match': match.group(0)[:50]})

        # Check entropy in strings
        for line in added_lines:
            for match in re.finditer(r'["\']([^"\']{20,})["\']|=\s*([a-zA-Z0-9+/=_\-]{20,})(?:\s|;|,|$)', line):
                candidate = match.group(1) or match.group(2)
                if candidate and len(candidate) >= 20:
                    entropy = self.shannon_entropy(candidate)
                    if entropy >= 4.5:
                        entropy_findings.append({'string': candidate[:50], 'entropy': round(entropy, 2)})

        return {'heuristics': heuristics, 'entropy': entropy_findings}

    def analyze_batch(self, batch):
        """Analyze batch of commits with LLM"""
        commits_info = []
        for item in batch:
            diff = item['diff'][:5000]
            commits_info.append({
                'hash': item['commit']['hash'],
                'subject': item['commit']['subject'],
                'heuristics': item['suspicious']['heuristics'][:5],
                'entropy_count': len(item['suspicious']['entropy']),
                'diff': diff
            })

        prompt = f"""Analyze these Git commits for real secrets (HIGH confidence only).

        Commits:
        {json.dumps(commits_info, indent=2)}

        Find: hardcoded credentials, API keys with valid prefixes, connection strings with real credentials, private keys.
        Ignore: test data, examples, placeholders (containing XXX or similar), mock values.

        IMPORTANT: Return ONLY a valid JSON array. Each finding must have:
        - commit_hash: string
        - file_path: string  
        - line_number: integer
        - snippet: string (max 150 chars, the actual code with the secret)
        - finding_type: string (e.g., "API Key", "Database Password", "AWS Credential", "Private Key", etc.)
        - confidence: "HIGH" or "MEDIUM" or "LOW"
        - rationale: string (brief explanation of why this is a real secret)

        Return [] if no real secrets found.

        Example format:
        [
          {{
            "commit_hash": "abc123",
            "file_path": "config.py", 
            "line_number": 10,
            "snippet": "API_KEY = 'sk-real-key-here'",
            "finding_type": "OpenAI API Key",
            "confidence": "HIGH",
            "rationale": "Hardcoded OpenAI API key with valid sk- prefix"
          }}
        ]
        """

        try:
            response = client.models.generate_content(
                model=self.model_name,
                contents=prompt
            )

            # Check if response is valid
            if not response or not response.text:
                print("Warning: Empty response from LLM")
                return []

            response_text = response.text.strip()

            # Try to extract JSON from markdown code blocks if present
            if '```json' in response_text:
                response_text = response_text.split('```json')[1].split('```')[0].strip()
            elif '```' in response_text:
                response_text = response.text.split('```')[1].split('```')[0].strip()

            findings = json.loads(response_text)
            return findings if isinstance(findings, list) else []
        except json.JSONDecodeError as e:
            print(f"Warning: JSON parse error - {str(e)[:60]}")
            return []
        except Exception as e:
            print(f"Warning: LLM error - {str(e)}")
            return []

    def scan(self):
        """Run scan"""
        branch_info = f" (branch: {self.branch})" if self.branch else ""
        print(f"Scanning {self.repo_path}{branch_info}, last {self.n_commits} commits)...")

        commits = self.get_commits()
        commits_to_analyze = []

        # Collect commits to analyze
        for commit in commits:
            try:
                diff = self.get_diff(commit['hash'])
                suspicious = self.find_suspicious(diff)

                added_lines_count = len([l for l in diff.split('\n')
                                         if l.startswith('+') and not l.startswith('+++')])

                # Decision logic:
                # - Small diffs (<100 lines): send anyway (fast to analyze)
                # - Large diffs (>=100 lines): only if heuristics/entropy found something
                should_analyze = (
                        added_lines_count < 100 or
                        suspicious['heuristics'] or
                        suspicious['entropy']
                )

                if should_analyze:
                    commits_to_analyze.append({
                        'commit': commit,
                        'diff': diff,
                        'suspicious': suspicious
                    })
            except Exception as e:
                print(f"Warning: Failed to process commit {commit['hash']}: {e}")
                continue

        if commits_to_analyze:
            print(f"Analyzing {len(commits_to_analyze)} commits with LLM...")
        else:
            print("No commits to analyze")

        # Analyze with LLM
        all_findings = []
        for i in range(0, len(commits_to_analyze), self.batch_size):
            batch = commits_to_analyze[i:i + self.batch_size]
            findings = self.analyze_batch(batch)
            all_findings.extend(findings)

        print(f"Scan complete: {len(all_findings)} secret(s) found")

        from datetime import datetime
        return {
            'scan_metadata': {
                'repository': str(self.repo_source),
                'branch': self.branch or 'default',
                'scan_date': datetime.now().isoformat(),
                'commits_scanned': len(commits),
                'commits_analyzed': len(commits_to_analyze),
                'total_findings': len(all_findings)
            },
            'findings': all_findings
        }


def main():
    parser = argparse.ArgumentParser(description='Scan Git repository for secrets')
    parser.add_argument('--repo', required=True, help='Local path or repository URL')
    parser.add_argument('--n', type=int, default=10, help='Number of commits (default: 10)')
    parser.add_argument('--branch', help='Branch to scan (optional, uses default branch if not specified)')
    parser.add_argument('--out', help='Output JSON file (default: stdout)')
    parser.add_argument('--model', default='gemini-2.5-flash', help='Gemini model')
    parser.add_argument('--batch', type=int, default=3, help='Batch size (default: 3)')
    args = parser.parse_args()

    if not os.getenv('GEMINI_API_KEY'):
        print("Error: GEMINI_API_KEY not set in environment")
        return 1

    try:
        with GitSecretsScanner(args.repo, args.n, args.branch, args.model, args.batch) as scanner:
            scanner.setup_repository(args.repo)
            report = scanner.scan()

            if args.out:
                with open(args.out, 'w', encoding='utf-8') as f:
                    json.dump(report, f, indent=2)
                print(f"Report saved to {args.out}")
            else:
                print(json.dumps(report, indent=2))

            return 0

    except Exception as e:
        print(f"Error: {e}")
        return 1


if __name__ == '__main__':
    exit(main())
