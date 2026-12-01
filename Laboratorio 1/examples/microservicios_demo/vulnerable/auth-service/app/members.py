@app.get('/api/v2/members/{member_id}')
def member_detail(member_id: int, principal=Depends(require_login)):
    record = member_repository.find(member_id)
    return {'id': record.id, 'private_email': record.email, 'billing_address': record.address}
