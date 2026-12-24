#!/bin/bash
set -x

tss_pcrreset_cmd=tsspcrreset
tss_pcrextend_cmd=tsspcrextend
PASSWD=testPassw0rd

if which ${tss_pcrreset_cmd} && which ${tss_pcrextend_cmd}; then
    :
else
    echo "TSS utils not found, please specify the correct path."
    exit 1
fi

DATA="This is some data to test"

for h in sha1 sha256 sha384; do
    echo "Testing Name Parameter: ${h} for OR policy"

    ##
    # setup is
    # 1. reset PCR 16
    # 2. add an authorization policy
    # 3. add a zero PCR 16 policy
    # 4. extend PCR 16 with 'aaa'
    # 5. add a policy with this value and repeat
    # 6. reset PCR 16 to begin testing
    ##
    ${tss_pcrreset_cmd} -ha 16
    rm -f test.pol
    # should fail: no hash specified
    ${bindir}/conditional_tpm2_policy add --or --policy-name "AUTH" --auth test.pol && exit 1
    ${bindir}/conditional_tpm2_policy add --policy-hash ${h} --or --policy-name "PCR16-0" --pcr-lock 16 test.pol || exit 1
    ${tss_pcrextend_cmd} -ha 16 -ic aaa
    ${bindir}/conditional_tpm2_policy add --or --policy-name "PCR16-extend" --pcr-lock 16 test.pol || exit 1
    ${tss_pcrextend_cmd} -ha 16 -ic aaa
    ${bindir}/conditional_tpm2_policy add --or --policy-name "PCR16-extendx2" --pcr-lock 16 test.pol || exit 1
    ${tss_pcrextend_cmd} -ha 16 -ic aaa
    ${tss_pcrreset_cmd} -ha 16

    ##
    # setup is
    # 1. create a standard public/private key pair with or policy
    # 2. seal data with or policy
    ##
    echo "This is a Message" > plain.txt
    ${bindir}/create_tpm2_key -n ${h} --or-policy test.pol  key.tpm || exit 1
    openssl rsa $ENGINE $INFORM -in key.tpm -pubout -out key.pub || exit 1
    echo ${DATA} | ${bindir}/seal_tpm2_data -n ${h} --or-policy test.pol  seal.tpm || exit 1

    ##
    # Now test passwordless unsealing
    ##
    openssl pkeyutl -sign -in plain.txt $ENGINE $KEYFORM -inkey key.tpm -out tmp.msg && \
	openssl pkeyutl -verify -in plain.txt -sigfile tmp.msg -inkey key.pub -pubin || exit 1
    ${bindir}/unseal_tpm2_data seal.tpm | grep -q "${DATA}" || exit 1
    ##
    # extend and try again (should work)
    ##
    ${tss_pcrextend_cmd} -ha 16 -ic aaa
    openssl pkeyutl -sign -in plain.txt $ENGINE $KEYFORM -inkey key.tpm -out tmp.msg && \
	openssl pkeyutl -verify -in plain.txt -sigfile tmp.msg -inkey key.pub -pubin || exit 1
    ${bindir}/unseal_tpm2_data seal.tpm | grep -q "${DATA}" || exit 1
    ##
    # extend and try again (should work)
    ##
    ${tss_pcrextend_cmd} -ha 16 -ic aaa
    openssl pkeyutl -sign -in plain.txt $ENGINE $KEYFORM -inkey key.tpm -out tmp.msg && \
	openssl pkeyutl -verify -in plain.txt -sigfile tmp.msg -inkey key.pub -pubin || exit 1
    ${bindir}/unseal_tpm2_data seal.tpm | grep -q "${DATA}" || exit 1
    ##
    # extend and try again (should fail)
    ##
    ${tss_pcrextend_cmd} -ha 16 -ic aaa
    openssl pkeyutl -sign -in plain.txt $ENGINE $KEYFORM -inkey key.tpm -out tmp.msg && exit 1
    ${bindir}/unseal_tpm2_data seal.tpm && exit 1
done
##
# Test policy mismatch
##
rm -f test.pol

##
# test hash mismatches
##
${tss_pcrreset_cmd} -ha 16
##
# creates with a sha1 hash
##
${bindir}/conditional_tpm2_policy add --policy-hash sha1 --or --policy-name "PCR16-0" --pcr-lock 16 test.pol || exit 1
${tss_pcrextend_cmd} -ha 16 -ic aaa
##
# adding a sha256 should fail
##
${bindir}/conditional_tpm2_policy add --policy-hash sha256 --or --policy-name "PCR16-extend" --pcr-lock 16 test.pol && exit 1
##
# adding sha1 should succeed
##
${bindir}/conditional_tpm2_policy add --policy-hash sha1 --or --policy-name "PCR16-extend" --pcr-lock 16 test.pol || exit 1
##
# creating with no hash (default sha256) should fail
##
echo ${DATA} | ${bindir}/seal_tpm2_data --or-policy test.pol  seal.tpm && exit 1
##
# creating with wrong hash should fail
##
echo ${DATA} | ${bindir}/seal_tpm2_data -n sha384 --or-policy test.pol  seal.tpm && exit 1
##
# creating with correct hash already checked above
##
exit 0
