# Copyright 2017-present Open Networking Foundation
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#    http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
from p4runtime_lib.switch import SwitchConnection
from p4.config.v1 import p4info_pb2 as p4config_pb2


def buildDeviceConfig(bmv2_json_file_path=None):
    "Builds the device config for BMv2"
   #changed device_config = p4config_pb2.P4DeviceConfig()
   # changed device_config.reassign = True
    with open(bmv2_json_file_path,"rb") as f:
        return f.read() #added this line
        # device_config.device_data = f.read()
    #return device_config


class Bmv2SwitchConnection(SwitchConnection):
    def buildDeviceConfig(self, **kwargs):
        return buildDeviceConfig(**kwargs)
