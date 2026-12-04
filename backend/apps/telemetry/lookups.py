"""PostgreSQL inet lookups for GenericIPAddressField (stored as ``inet``)."""

from django.db.models import GenericIPAddressField, Lookup


@GenericIPAddressField.register_lookup
class NetContainedOrEqual(Lookup):
    """``src_ip__net_within="10.0.0.0/8"`` → ``src_ip <<= '10.0.0.0/8'::inet``."""

    lookup_name = "net_within"

    def as_sql(self, compiler, connection):
        lhs, lhs_params = self.process_lhs(compiler, connection)
        rhs, rhs_params = self.process_rhs(compiler, connection)
        return f"{lhs} <<= {rhs}::inet", [*lhs_params, *rhs_params]

    def get_db_prep_lookup(self, value, connection):
        # A CIDR string is not a valid single address, so skip the field's own preparation.
        return ("%s", [str(value)])
