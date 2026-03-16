from app import app, db, Vendor


def seed_vendors() -> None:
    """
    Seed the database with a small, realistic portfolio of sample vendors.

    These are described and justified in SAMPLE_VENDORS.md.
    """
    with app.app_context():
        vendors = [
            Vendor(
                name="Safe Office Supplies",
                domain="safeofficesupplies.example",
                email="vendor@safeofficesupplies.example",
                category="Office Supplies",
                risk_score=10,
                criticality="Low",
                data_sensitivity="Low",
                status="Active",
                handles_personal_data=False,
                regulation_impact=None,
            ),
            Vendor(
                name="CloudStorage Pro",
                domain="cloudstoragepro.example",
                email="contact@cloudstoragepro.example",
                category="Cloud",
                risk_score=30,
                criticality="High",
                data_sensitivity="High",
                status="Active",
                handles_personal_data=True,
                regulation_impact="GDPR",
            ),
            Vendor(
                name="PayQuick Solutions",
                domain="payquicksolutions.example",
                email="security@payquicksolutions.example",
                category="Payment",
                risk_score=80,
                criticality="High",
                data_sensitivity="High",
                status="Active",
                handles_personal_data=True,
                regulation_impact="PCI-DSS, GDPR",
            ),
            Vendor(
                name="HRPeople Ltd",
                domain="hrpeople.example",
                email="support@hrpeople.example",
                category="HR",
                risk_score=40,
                criticality="Medium",
                data_sensitivity="High",
                status="Active",
                handles_personal_data=True,
                regulation_impact="GDPR",
            ),
            Vendor(
                name="MarketPro Agency",
                domain="marketpro.example",
                email="info@marketpro.example",
                category="Marketing",
                risk_score=25,
                criticality="Medium",
                data_sensitivity="Medium",
                status="Active",
                handles_personal_data=True,
                regulation_impact="GDPR (marketing consents)",
            ),
            Vendor(
                name="ITGuard Support",
                domain="itguard.example",
                email="helpdesk@itguard.example",
                category="IT",
                risk_score=60,
                criticality="High",
                data_sensitivity="High",
                status="Under Review",
                handles_personal_data=True,
                regulation_impact="GDPR",
            ),
        ]

        for v in vendors:
            # Initialise derived risk values based on context and static VT scores.
            v.recompute_risks()

        db.session.add_all(vendors)
        db.session.commit()
        print("Demo vendors added successfully.")


if __name__ == "__main__":
    seed_vendors()