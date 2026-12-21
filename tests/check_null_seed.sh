#!/bin/bash
set -x

newfile=`pwd`/new.null.name
last=$(sed 's/.*\(.\)$/\1/' ${TPM_NULL_NAME})
new=0
[ ${last} = "0" ] && new=1
sed "s/${last}\$/${new}/" ${TPM_NULL_NAME} > ${newfile}
TPM_NULL_NAME=${newfile}
##
# from here null name check should mismatch
##
${bindir}/create_tpm2_key tmp.tpm 2> tmp.txt && exit 1
##
# failure should have a null name mismatch message
##
grep -q 'NULL name mismatch' tmp.txt || exit 1
rm -f ${newfile}
exit 0
