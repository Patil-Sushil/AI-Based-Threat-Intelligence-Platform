# CVSS-based organizational risk scoring engine

class RiskScorer:
    @staticmethod
    def calculate_host_score(vulnerabilities, active_threats, asset_criticality):
        """
        Calculate a risk score (0 to 100) for a single host.
        - vulnerabilities: list of CVSS scores (e.g. [10.0, 8.8])
        - active_threats: list of threat severity levels (e.g. ['Critical', 'Medium'])
        - asset_criticality: multiplier based on importance (1 = Low, 2 = Medium, 3 = High, 4 = Critical)
        """
        # 1. Calculate vulnerability factor (max CVSS + log of sum of other CVSS scores)
        vuln_score = 0
        if vulnerabilities:
            max_cvss = max(vulnerabilities)
            other_sum = sum(vulnerabilities) - max_cvss
            # Increment slightly for each additional vulnerability
            vuln_score = min(10.0, max_cvss + (other_sum * 0.1))
        
        # 2. Calculate active threat factor
        threat_score = 0
        severity_weights = {
            'CRITICAL': 10.0,
            'HIGH': 7.5,
            'MEDIUM': 5.0,
            'LOW': 2.5
        }
        for threat in active_threats:
            weight = severity_weights.get(threat.upper(), 0)
            threat_score = max(threat_score, weight) # Focus on maximum severity threat
            
        # 3. Combine with weights (60% active threats, 40% known vulnerabilities)
        base_risk = (threat_score * 0.6) + (vuln_score * 0.4)
        
        # 4. Apply asset criticality multiplier
        # Max scale: Low (x0.8), Medium (x1.0), High (x1.15), Critical (x1.3)
        criticality_multipliers = {
            1: 0.8,
            2: 1.0,
            3: 1.15,
            4: 1.3
        }
        multiplier = criticality_multipliers.get(asset_criticality, 1.0)
        
        final_score = base_risk * 10.0 * multiplier
        return min(100, max(0, int(round(final_score))))

    @staticmethod
    def calculate_org_risk(endpoints, active_threats_count):
        """
        Calculate the aggregate organization risk score (0 to 100).
        """
        if not endpoints:
            return 0
            
        # Average endpoint risk score
        host_scores = [e.get('risk_score', 0) for e in endpoints if e.get('status') != 'Isolated']
        isolated_count = sum(1 for e in endpoints if e.get('status') == 'Isolated')
        
        if not host_scores:
            return 0
            
        avg_host_risk = sum(host_scores) / len(host_scores)
        
        # Threat density penalty
        threat_penalty = min(20, active_threats_count * 3)
        
        # Isolation bonus (mitigates risk)
        isolation_bonus = min(15, isolated_count * 5)
        
        org_risk = avg_host_risk + threat_penalty - isolation_bonus
        return min(100, max(10, int(round(org_risk))))
