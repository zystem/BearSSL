# the image of ClusterFuzzLite; pinned by digest (checked 2026-12-16)
FROM gcr.io/oss-fuzz-base/base-builder:ubuntu-24-04@sha256:5c9ca0aedf9137c79c36219a47904393c3a0dcfd9ac3ae0d6cefd47a69ce482b
COPY . $SRC/bearssl
WORKDIR $SRC/bearssl
COPY .clusterfuzzlite/build.sh $SRC/build.sh
