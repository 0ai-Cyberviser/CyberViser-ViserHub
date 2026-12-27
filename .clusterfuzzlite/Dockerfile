# ClusterFuzzLite Dockerfile for CyberViser Hancock (Python / Atheris)
# This Dockerfile is used by ClusterFuzzLite to build fuzz targets in an isolated environment.

FROM gcr.io/oss-fuzz-base/base-builder-python

# Copy the entire project source code into $SRC
COPY . $SRC/

# ClusterFuzzLite executes $SRC/build.sh, which must come from .clusterfuzzlite/build.sh
COPY .clusterfuzzlite/build.sh $SRC/build.sh
RUN chmod +x $SRC/build.sh

# Set working directory
WORKDIR $SRC
